import logging
import smtplib
import socket
import secrets
from datetime import timedelta
from io import BytesIO

from django.conf import settings
from django.core.mail import EmailMultiAlternatives
from django.urls import reverse
from django.template.loader import render_to_string
from django.utils import timezone
from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.pdfgen import canvas
from django.contrib.auth.hashers import make_password, check_password

from .models import Booking, EmailNotification, EmailOTP

logger = logging.getLogger(__name__)

OTP_MAX_ATTEMPTS = 5
OTP_LIFETIME_SECONDS = 300
OTP_RESEND_SECONDS = 60


def _mask_email(email):
    """Return a log-safe masked email address."""
    email = str(email or '').strip()
    if '@' not in email:
        return '<invalid>'
    local, domain = email.rsplit('@', 1)
    visible = local[:2] if len(local) >= 2 else '*'
    return f"{visible}***@{domain}"


def generate_secure_otp():
    return f"{secrets.randbelow(1000000):06d}"


def hash_otp(user, otp):
    """Create a salted Django password hash for the user-bound OTP."""
    return make_password(f"{user.pk}:{otp}", hasher='pbkdf2_sha256')


def verify_otp_hash(user, submitted_otp, stored_hash):
    return check_password(f"{user.pk}:{submitted_otp}", stored_hash)


def create_or_refresh_otp(user):
    otp = generate_secure_otp()
    now = timezone.now()
    record, created = EmailOTP.objects.update_or_create(
        user=user,
        defaults={
            "otp_hash": hash_otp(user, otp),
            "expires_at": now + timedelta(seconds=OTP_LIFETIME_SECONDS),
            "resend_available_at": now + timedelta(seconds=OTP_RESEND_SECONDS),
            "attempts": 0,
        },
    )
    return otp, record


class EmailDeliveryError(Exception):
    """Safe, user-facing email delivery failure."""


def _send_message(subject, recipient, plain_message, template_name, context,
                  notification_type=None, unique_key=None, user=None):
    recipient = str(recipient or "").strip().lower()
    if not recipient or "@" not in recipient:
        raise EmailDeliveryError("A valid recipient email address is required.")

    receipt = None
    if notification_type and unique_key:
        receipt, created = EmailNotification.objects.get_or_create(
            notification_type=notification_type,
            unique_key=unique_key,
            defaults={"user": user, "recipient": recipient},
        )
        if receipt.status == EmailNotification.Status.SENT:
            return True

    html_message = render_to_string(template_name, context)
    message = EmailMultiAlternatives(
        subject=subject,
        body=plain_message,
        from_email=settings.DEFAULT_FROM_EMAIL,
        to=[recipient],
        reply_to=[settings.REPLY_TO_EMAIL],
    )
    message.attach_alternative(html_message, "text/html")

    logger.info("Email send attempt: type=%s backend=%s recipient=%s host=%s port=%s", notification_type or "other", settings.EMAIL_BACKEND, _mask_email(recipient), settings.EMAIL_HOST, settings.EMAIL_PORT)

    try:
        sent = message.send(fail_silently=False)
        if sent != 1:
            raise EmailDeliveryError("The email backend did not confirm delivery.")
        if receipt:
            receipt.status = EmailNotification.Status.SENT
            receipt.error = ""
            receipt.sent_at = timezone.now()
            receipt.save(update_fields=["status", "error", "sent_at"])
        logger.info("Email notification sent: type=%s recipient=%s backend=%s send_result=%s", notification_type or "other", _mask_email(recipient), settings.EMAIL_BACKEND, sent)
        return True
    except smtplib.SMTPAuthenticationError as exc:
        smtp_code = getattr(exc, "smtp_code", None)
        smtp_error = getattr(exc, "smtp_error", None)
        if isinstance(smtp_error, bytes):
            smtp_detail = smtp_error.decode("ascii", "replace")
        else:
            smtp_detail = str(smtp_error or "not provided")
        if receipt:
            receipt.status = EmailNotification.Status.FAILED
            receipt.error = f"SMTPAuthenticationError code={smtp_code or 'unknown'}"
            receipt.save(update_fields=["status", "error"])
        logger.exception(
            "Gmail SMTP authentication failed: host=%s port=%s exception=%s smtp_code=%s smtp_detail=%s",
            settings.EMAIL_HOST,
            settings.EMAIL_PORT,
            type(exc).__name__,
            smtp_code if smtp_code is not None else "unknown",
            smtp_detail,
        )
        raise EmailDeliveryError("Gmail authentication failed.") from exc
    except (smtplib.SMTPConnectError, smtplib.SMTPServerDisconnected) as exc:
        if receipt:
            receipt.status = EmailNotification.Status.FAILED
            receipt.error = f"{type(exc).__name__}: {str(exc)[:200]}"
            receipt.save(update_fields=["status", "error"])
        logger.exception(
            "Gmail SMTP connection failed: host=%s port=%s exception=%s detail=%s",
            settings.EMAIL_HOST,
            settings.EMAIL_PORT,
            type(exc).__name__,
            str(exc) or "not provided",
        )
        raise EmailDeliveryError("Could not connect to Gmail SMTP.") from exc
    except smtplib.SMTPException as exc:
        if receipt:
            receipt.status = EmailNotification.Status.FAILED
            receipt.error = f"{type(exc).__name__}: {str(exc)[:200]}"
            receipt.save(update_fields=["status", "error"])
        logger.exception(
            "Gmail SMTP delivery rejected: host=%s port=%s exception=%s detail=%s",
            settings.EMAIL_HOST,
            settings.EMAIL_PORT,
            type(exc).__name__,
            str(exc) or "not provided",
        )
        raise EmailDeliveryError("Gmail could not complete the email delivery.") from exc
    except (socket.timeout, TimeoutError) as exc:
        logger.exception(
            "Gmail SMTP connection timed out: host=%s port=%s exception=%s detail=%s",
            settings.EMAIL_HOST,
            settings.EMAIL_PORT,
            type(exc).__name__,
            str(exc) or "not provided",
        )
        raise EmailDeliveryError("The SMTP connection timed out.") from exc
    except (socket.gaierror, ConnectionError, OSError) as exc:
        logger.exception(
            "Gmail SMTP connection error: host=%s port=%s exception=%s detail=%s",
            settings.EMAIL_HOST,
            settings.EMAIL_PORT,
            type(exc).__name__,
            str(exc) or "not provided",
        )
        raise EmailDeliveryError("Could not establish an SMTP connection.") from exc
    except Exception as exc:
        if receipt:
            receipt.status = EmailNotification.Status.FAILED
            receipt.error = type(exc).__name__
            receipt.save(update_fields=["status", "error"])
        logger.exception("TravelX email delivery failed: type=%s recipient=%s exception=%s", notification_type or "other", _mask_email(recipient), type(exc).__name__)
        raise EmailDeliveryError("TravelX email delivery failed.") from exc


def send_verification_otp(user, otp):
    recipient = str(getattr(user, "email", "") or "").strip().lower()
    logger.info("OTP email function called: user_id=%s recipient=%s backend=%s", user.pk, _mask_email(recipient), settings.EMAIL_BACKEND)

    plain = (
        f"Hello {user.username},\n\n"
        f"Your TravelX verification code is: {otp}\n\n"
        "This code expires in 5 minutes. You have a maximum of 5 incorrect attempts.\n"
        "Never share this code with anyone. TravelX will never ask for it."
    )
    return _send_message(
        "Verify Your TravelX Account – OTP",
        user.email,
        plain,
        "emails/verification_email.html",
        {"username": user.username, "otp": otp},
        "otp_verification",
        f"otp-verification:{user.pk}:{timezone.now().strftime('%Y%m%d%H%M%S%f')}",
        user,
    )


def send_verification_email(user, request=None):
    otp, record = create_or_refresh_otp(user)
    try:
        return send_verification_otp(user, otp)
    except EmailDeliveryError:
        record.resend_available_at = timezone.now()
        record.save(update_fields=['resend_available_at'])
        raise


def send_welcome_email(user):
    plain = f"Welcome to TravelX, {user.username}. Your account is now verified."
    return _send_message("Welcome to TravelX", user.email, plain,
                         "emails/welcome_email.html", {"username": user.username},
                         "welcome", f"welcome:{user.pk}", user)


def send_booking_confirmation(booking):
    if booking.status != "Confirmed":
        logger.warning("Booking confirmation email skipped: booking_id=%s status=%s", booking.pk, booking.status)
        return False

    registered_user = getattr(booking, "user", None)
    recipient = str(getattr(registered_user, "email", "") or "").strip().lower()
    if not recipient or '@' not in recipient:
        logger.error("Booking confirmation email has no valid registered-user recipient: booking_id=%s", booking.pk)
        return False

    # Booking.email is kept equal to the authenticated user's registered email.
    if booking.email != recipient:
        booking.email = recipient
        Booking.objects.filter(pk=booking.pk).update(email=recipient)

    logger.info("Booking email function called: booking_id=%s recipient=%s status=%s", booking.pk, _mask_email(recipient), booking.status)

    unique_key = f"booking-confirmation:{booking.pk}"
    already_sent = EmailNotification.objects.filter(
        notification_type="booking_confirmation",
        unique_key=unique_key,
        status=EmailNotification.Status.SENT,
    ).exists()
    if already_sent:
        return True

    plain = (
        f"Customer Name: {booking.name}\n"
        f"Customer Email: {recipient}\n"
        f"Contact Number: {booking.phone}\n"
        f"Your TravelX booking #{booking.pk} is confirmed.\n"
        f"Ticket Number: {getattr(booking, 'ticket_number', '') or 'TravelX-' + str(booking.pk)}\n"
        f"Destination: {booking.destination}\n"
        f"Package / Plan: {booking.plan} days\n"
        f"Travel Date: {booking.date}\n"
        f"Return Date: {booking.return_date if booking.return_date else 'Not specified'}\n"
        f"Number of Passengers: {booking.passenger_count}\n"
        f"Total Booking Amount: Rs. {booking.price}\n"
        f"Booking Status: CONFIRMED\n"
        f"Payment Status: {getattr(booking, 'payment_status', 'DEMO / NOT REQUIRED')}\n"
        f"Booking Date: {timezone.localtime(booking.created_at).strftime('%Y-%m-%d %H:%M')}\n"
    )
    message = EmailMultiAlternatives(
        subject="TravelX – Your Booking is Confirmed!",
        body=plain,
        from_email=settings.DEFAULT_FROM_EMAIL,
        to=[recipient],
        reply_to=[settings.REPLY_TO_EMAIL],
    )
    message.attach_alternative(
        render_to_string("emails/booking_confirmation.html", {"booking": booking}),
        "text/html",
    )

    ticket_pdf = None
    pdf_error = None
    try:
        ticket_pdf = send_booking_ticket_pdf(booking)
    except Exception as exc:
        pdf_error = f"{type(exc).__name__}: {exc}"
        logger.exception(
            "TravelX ticket PDF generation failed: booking_id=%s exception=%s detail=%s",
            booking.pk,
            type(exc).__name__,
            str(exc),
        )

    notification, created = EmailNotification.objects.get_or_create(
        notification_type="booking_confirmation",
        unique_key=unique_key,
        defaults={"user": booking.user, "recipient": recipient},
    )

    if not ticket_pdf:
        notification.status = EmailNotification.Status.FAILED
        notification.error = pdf_error or "PDF ticket could not be generated"
        notification.save(update_fields=["status", "error"])
        logger.error("[BOOKING] Confirmation email not sent because the PDF ticket is unavailable: booking_id=%s", booking.pk)
        raise EmailDeliveryError("The booking ticket PDF could not be generated.")

    filename, content, mime_type = ticket_pdf
    if not content.startswith(b"%PDF-") or mime_type != "application/pdf":
        notification.status = EmailNotification.Status.FAILED
        notification.error = "Invalid PDF payload returned by the ticket generator"
        notification.save(update_fields=["status", "error"])
        logger.error("Invalid PDF payload for booking_id=%s filename=%s", booking.pk, filename)
        raise EmailDeliveryError("The booking ticket PDF is invalid.")

    message.attach(filename, content, mime_type)
    logger.info("[BOOKING] Real PDF ticket attached: booking_id=%s filename=%s", booking.pk, filename)

    try:
        sent = message.send(fail_silently=False)
        if sent != 1:
            raise EmailDeliveryError("The email backend did not confirm delivery.")
        notification.status = EmailNotification.Status.SENT
        notification.error = ""
        notification.sent_at = timezone.now()
        notification.save(update_fields=["status", "error", "sent_at"])
        logger.info("Email notification sent: type=%s recipient=%s backend=%s send_result=%s", "booking_confirmation", _mask_email(recipient), settings.EMAIL_BACKEND, sent)
        return True
    except Exception as exc:
        notification.status = EmailNotification.Status.FAILED
        notification.error = type(exc).__name__
        notification.save(update_fields=["status", "error"])
        logger.exception("TravelX booking confirmation failed: booking_id=%s recipient=%s exception=%s", booking.pk, _mask_email(recipient), type(exc).__name__)
        if isinstance(exc, EmailDeliveryError):
            raise
        raise EmailDeliveryError("The booking confirmation email could not be sent.") from exc


def send_booking_confirmation_after_commit(booking_id):
    """Fetch and send a confirmed booking only after the database transaction commits."""
    try:
        booking = Booking.objects.get(pk=booking_id)
        logger.info("Booking saved and ready for confirmation email: booking_id=%s status=%s", booking.pk, booking.status)
        return send_booking_confirmation(booking)
    except Exception as exc:
        logger.exception("Post-commit booking confirmation trigger failed: booking_id=%s exception=%s", booking_id, type(exc).__name__)
        return False


def send_payment_confirmation(booking, payment=None, server_verified=False):
    if not server_verified:
        return False
    payment_id = getattr(payment, "transaction_id", None) or getattr(payment, "id", None) or booking.pk
    plain = f"Your TravelX payment for booking #{booking.pk} was confirmed."
    return _send_message("TravelX Payment Receipt", booking.email, plain,
                         "emails/payment_confirmation.html",
                         {"booking": booking, "payment": payment},
                         "payment_confirmation", f"payment-confirmation:{payment_id}", booking.user)


def send_cancellation_confirmation(booking):
    if booking.status != "Cancelled":
        logger.warning("Cancellation email skipped: booking_id=%s status=%s", booking.pk, booking.status)
        return False

    registered_user = getattr(booking, "user", None)
    recipient = str(getattr(registered_user, "email", "") or "").strip().lower()
    if not recipient or '@' not in recipient:
        logger.error("Cancellation confirmation email has no valid registered-user recipient: booking_id=%s", booking.pk)
        return False

    if booking.email != recipient:
        booking.email = recipient
        Booking.objects.filter(pk=booking.pk).update(email=recipient)

    logger.info("Cancellation email function called: booking_id=%s recipient=%s status=%s", booking.pk, _mask_email(recipient), booking.status)

    unique_key = f"cancellation-confirmation:{booking.pk}"
    already_sent = EmailNotification.objects.filter(
        notification_type="cancellation_confirmation",
        unique_key=unique_key,
        status=EmailNotification.Status.SENT,
    ).exists()
    if already_sent:
        return True

    demo_cancellation = bool(getattr(booking, 'demo_mode', False) or getattr(settings, 'TRAVELX_DEMO_MODE', False))
    if demo_cancellation:
        refund_status = "DEMO / NOT APPLICABLE"
        refund_amount_display = "DEMO / NOT APPLICABLE"
        cancellation_charge_display = "DEMO / NOT APPLICABLE"
    else:
        refund_status = getattr(booking, 'refund_status', '') or "Refund Pending"
        refund_amount_display = f"Rs. {booking.refund_amount}" if booking.refund_amount is not None else "Pending"
        try:
            cancellation_charge_display = f"Rs. {int(float(booking.price) * 0.20)}"
        except (TypeError, ValueError):
            cancellation_charge_display = "20%"

    plain = (
        f"Customer Name: {booking.name}\n"
        f"Customer Email: {recipient}\n"
        f"Booking ID: TX-{booking.pk}\n"
        f"Cancellation Reference: {booking.cancellation_reference or 'Not available'}\n"
        f"Destination: {booking.destination}\n"
        f"Travel Date: {booking.date}\n"
        f"Original Booking Amount: Rs. {booking.price}\n"
        f"Cancellation Charge: {cancellation_charge_display}\n"
        f"Refund Amount: {refund_amount_display}\n"
        f"Refund Status: {refund_status}\n"
        f"Cancellation Date: {timezone.localtime(booking.cancelled_at).strftime('%Y-%m-%d %H:%M') if booking.cancelled_at else 'Not available'}\n"
    )
    message = EmailMultiAlternatives(
        subject="TravelX – Your Booking Cancellation Confirmation",
        body=plain,
        from_email=settings.DEFAULT_FROM_EMAIL,
        to=[recipient],
        reply_to=[settings.REPLY_TO_EMAIL],
    )
    message.attach_alternative(
        render_to_string("emails/cancellation_confirmation.html", {
            "booking": booking,
            "demo_cancellation": demo_cancellation,
            "refund_status": refund_status,
            "refund_amount_display": refund_amount_display,
            "cancellation_charge_display": cancellation_charge_display,
        }),
        "text/html",
    )

    notification, created = EmailNotification.objects.get_or_create(
        notification_type="cancellation_confirmation",
        unique_key=unique_key,
        defaults={"user": booking.user, "recipient": recipient},
    )
    try:
        sent = message.send(fail_silently=False)
        if sent != 1:
            raise EmailDeliveryError("The email backend did not confirm delivery.")
        notification.status = EmailNotification.Status.SENT
        notification.error = ""
        notification.sent_at = timezone.now()
        notification.save(update_fields=["status", "error", "sent_at"])
        logger.info("Email notification sent: type=%s recipient=%s backend=%s send_result=%s", "cancellation_confirmation", _mask_email(recipient), settings.EMAIL_BACKEND, sent)
        return True
    except Exception as exc:
        notification.status = EmailNotification.Status.FAILED
        notification.error = type(exc).__name__
        notification.save(update_fields=["status", "error"])
        logger.exception("TravelX cancellation confirmation failed: booking_id=%s recipient=%s exception=%s", booking.pk, _mask_email(recipient), type(exc).__name__)
        if isinstance(exc, EmailDeliveryError):
            raise
        raise EmailDeliveryError("The cancellation confirmation email could not be sent.") from exc


def send_password_reset_email(user, reset_url):
    plain = f"Reset your TravelX password: {reset_url}\nThis link is time-limited."
    unique = f"password-reset:{user.pk}:{timezone.now().strftime('%Y%m%d%H%M%S%f')}"
    return _send_message("TravelX Password Reset", user.email, plain,
                         "emails/password_reset.html",
                         {"username": user.username, "reset_url": reset_url},
                         "password_reset", unique, user)


def send_booking_ticket_pdf(booking):
    """Return a Ticket PDF payload for an existing confirmed booking."""
    if booking.status != "Confirmed":
        return None

    output = BytesIO()
    pdf = canvas.Canvas(output, pagesize=A4)
    width, height = A4

    pdf.setFillColor(colors.HexColor("#667eea"))
    pdf.rect(0, height - 90, width, 90, fill=1, stroke=0)
    pdf.setFillColor(colors.white)
    pdf.setFont("Helvetica-Bold", 24)
    pdf.drawString(50, height - 55, "TravelX")
    pdf.setFont("Helvetica", 12)
    pdf.drawString(50, height - 75, "TRAVEL BOOKING TICKET")

    pdf.setFillColor(colors.black)
    pdf.setFont("Helvetica-Bold", 16)
    pdf.drawString(50, height - 130, f"Booking Reference: TX-{booking.pk}")

    pdf.setFont("Helvetica", 11)
    details = [
        ("Customer", booking.name),
        ("Registered Email", booking.email),
        ("Contact Number", booking.phone),
        ("Destination", booking.destination),
        ("Travel Date", str(booking.date)),
        ("Package / Plan", booking.plan),
        ("Final Stored Price", f"Rs. {booking.price}"),
        ("Booking Status", booking.status),
        ("Payment Status", getattr(booking, "payment_status", "Pending")),
        ("Ticket Number", getattr(booking, "ticket_number", "") or f"TravelX-{booking.pk}"),
        ("Booking Date", timezone.localtime(booking.created_at).strftime("%Y-%m-%d %H:%M")),
        ("Return Date", str(booking.return_date) if booking.return_date else "Not specified"),
        ("Number of Passengers", str(booking.passenger_count)),
    ]
    y = height - 170
    for label, value in details:
        pdf.setFont("Helvetica-Bold", 10)
        pdf.drawString(50, y, f"{label}: ")
        pdf.setFont("Helvetica", 10)
        pdf.drawString(170, y, str(value))
        y -= 28

    pdf.setStrokeColor(colors.HexColor("#667eea"))
    pdf.line(50, 80, width - 50, 80)
    pdf.setFillColor(colors.HexColor("#555555"))
    pdf.setFont("Helvetica", 9)
    pdf.drawString(50, 60, "TravelX · Present this ticket with valid identity at check-in.")

    pdf.save()
    output.seek(0)
    return (f"TravelX_Ticket_{booking.pk}.pdf", output.read(), "application/pdf")


def send_cancellation_confirmation_after_commit(booking_id):
    """Fetch and send the cancellation email only after commit."""
    try:
        booking = Booking.objects.get(pk=booking_id)
        logger.info("Cancellation saved and ready for email: booking_id=%s status=%s", booking.pk, booking.status)
        return send_cancellation_confirmation(booking)
    except Exception as exc:
        logger.exception("Post-commit cancellation trigger failed: booking_id=%s exception=%s", booking_id, type(exc).__name__)
        return False
