from django.db import models
from django.contrib.auth.models import User

class Profile(models.Model):
    user = models.OneToOneField(User, on_delete=models.CASCADE)

    gender = models.CharField(max_length=20, choices=[
        ('Male','Male'),
        ('Female','Female'),
        ('Other','Other')
    ], blank=True)

    image = models.ImageField(upload_to='media', default='profiles/default.jpg')

    def __str__(self):
        return self.user.username