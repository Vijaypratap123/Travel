from django.urls import path
from . import views

app_name = 'profiles'

urlpatterns = [
    path('', views.profile, name='profile'),          
    path('edit/', views.edit_profile, name='edit'), 
    path('book/', views.book_trip, name='book'), 
    path("history",views.booking_history, name="history"),
    path('cancel-booking/<int:id>/', views.cancel_booking, name='cancel_booking'),
]