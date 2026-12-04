from django.shortcuts import render, redirect, get_object_or_404
from django.contrib.auth.decorators import login_required
from django.contrib import messages
from .models import Profile
from app.models import Booking
from .forms import Set_profile, Update_user
from django.db import transaction
from app.email_utils import send_booking_confirmation_after_commit, send_cancellation_confirmation_after_commit
from django.utils import timezone
from django.conf import settings

# ✅ PROFILE PAGE
@login_required
def profile(request):
    profile, created = Profile.objects.get_or_create(user=request.user)

    return render(request, 'home/profiles.html', {
        'profile': profile
    })


# ✅ EDIT PROFILE
@login_required
def edit_profile(request):
    profile, created = Profile.objects.get_or_create(user=request.user)

    profile_form = Set_profile(request.POST or None, request.FILES or None, instance=profile)
    user_form = Update_user(request.POST or None, instance=request.user)

    if request.method == 'POST':
        if profile_form.is_valid() and user_form.is_valid():
            profile_form.save()
            user_form.save()
            messages.success(request, "Profile Updated ✅")
            return redirect('home')

    return render(request, 'home/edit_profile.html', {
        'form': profile_form,
        'userss': user_form,
        'profile': profile
    })


# ✅ BOOK TRIP
@login_required
def book_trip(request):
    if request.method == "POST":
        registered_email = (request.user.email or '').strip().lower()
        if not registered_email:
            messages.error(request, "Your account does not have a registered email address.")
            return redirect('profiles:history')

        name = request.POST.get('name', '').strip()
        destination = request.POST.get('destination', '').strip()
        date = request.POST.get('date')
        return_date = request.POST.get('return_date') or None
        try:
            passenger_count = max(1, int(request.POST.get('passenger_count', '1') or 1))
        except (TypeError, ValueError):
            passenger_count = 1

        plan = request.POST.get('plan')
        price = {'3': '9999', '5': '17999', '7': '24999'}.get(plan)
        if not price:
            messages.error(request, "Please select a valid travel package.")
            return redirect('profiles:history')

        with transaction.atomic():
            booking = Booking.objects.create(
                user=request.user,
                name=name,
                email=registered_email,
                destination=destination,
                date=date,
                return_date=return_date,
                passenger_count=passenger_count,
                plan=plan,
                price=price,
                status="Confirmed" if settings.TRAVELX_DEMO_MODE else "Pending",
                payment_status="DEMO / NOT REQUIRED" if settings.TRAVELX_DEMO_MODE else "Pending",
                payment_method="Demo - No Payment" if settings.TRAVELX_DEMO_MODE else "",
                demo_mode=settings.TRAVELX_DEMO_MODE,
            )
            if not booking.ticket_number:
                booking.ticket_number = f"TX-{booking.created_at.strftime('%Y%m%d')}-{booking.pk}"
                booking.save(update_fields=['ticket_number'])

            if settings.TRAVELX_DEMO_MODE:
                import logging
                logging.getLogger(__name__).info(
                    "Profile booking saved: booking_id=%s status=%s recipient=%s demo_mode=%s",
                    booking.pk,
                    booking.status,
                    registered_email,
                    booking.demo_mode,
                )
                transaction.on_commit(
                    lambda booking_id=booking.pk:
                    send_booking_confirmation_after_commit(booking_id)
                )

        messages.success(request, "Booking Created Successfully 🎉")

    return redirect('profiles:history')


# ✅ BOOKING HISTORY
# ✅ BOOKING HISTORY
@login_required
def booking_history(request):

    bookings = (
        Booking.objects
        .filter(user=request.user)
        .exclude(status__iexact="Cancelled")
        .order_by("-id")
    )

    return render(request, 'home/history.html', {
        'bookings': bookings
    })
# ✅ CANCEL BOOKING (20% deduction)
@login_required
def cancel_booking(request, id):
    booking = get_object_or_404(Booking, id=id)

    # 🔥 old messages clear
    storage = messages.get_messages(request)
    storage.used = True

    if booking.user != request.user:
        messages.error(request, "Unauthorized ❌")
        return redirect('profiles:history')

    if booking.status == "Cancelled":
        messages.warning(request, "Already Cancelled ⚠️")
        return redirect('profiles:history')

    price = int(booking.price)
    demo_cancellation = settings.TRAVELX_DEMO_MODE or booking.demo_mode
    if demo_cancellation:
        if settings.TRAVELX_DEMO_MODE and booking.status != "Confirmed":
            messages.error(request, "Only confirmed demo bookings can be cancelled.")
            return redirect('profiles:history')

        refund = None
        booking.refund_amount = None
        booking.refund_status = "DEMO / NOT APPLICABLE"
    else:
        refund = price - int(price * 0.2)
        booking.refund_amount = refund
        booking.refund_status = "Refund Pending"

    now = timezone.now()
    booking.status = "Cancelled"
    booking.refund_amount = refund
    booking.cancelled_at = now
    booking.cancellation_reference = f"TX-CAN-{booking.pk}-{now.strftime('%Y%m%d%H%M%S')}"
    booking.refund_status = "DEMO / NOT APPLICABLE" if demo_cancellation else "Refund Pending"
    booking.refund_initiated_at = now
    booking.save(update_fields=['status', 'refund_amount', 'cancelled_at', 'cancellation_reference', 'refund_status', 'refund_initiated_at'])
    transaction.on_commit(lambda booking_id=booking.pk: send_cancellation_confirmation_after_commit(booking_id))

    if demo_cancellation:
        messages.success(request, "Booking cancelled. Refund: DEMO / NOT APPLICABLE — no real payment was collected.")
    else:
        messages.success(request, f"Booking cancelled. Refund ₹{refund} (20% cancellation charge applied).")

    return redirect('profiles:history')