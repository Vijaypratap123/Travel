from django import forms
from .models import Profile
from django.contrib.auth.models import User

class Set_profile(forms.ModelForm):
    class Meta:
        model = Profile
        fields = ['gender', 'image']

        widgets = {
            'gender': forms.Select(attrs={'class': 'form-control'}),

            # 🔥 THIS LINE FIXES YOUR PROBLEM
            'image': forms.FileInput(attrs={'class': 'form-control'},),
        }
    
    
class Update_user(forms.ModelForm):
    class Meta:
        model = User
        fields = ['first_name', 'last_name', 'email']

        widgets = {
            'first_name': forms.TextInput(attrs={'class':'form-control'}),
            'last_name': forms.TextInput(attrs={'class':'form-control'}),
            'email': forms.EmailInput(attrs={'class':'form-control'}),
        }
        
        
        
