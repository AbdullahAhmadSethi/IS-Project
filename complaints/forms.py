from django import forms
from django.contrib.auth.password_validation import validate_password

from .models import CommitteeUser, Complaint


class ComplaintSubmissionForm(forms.Form):
    """Anonymous complaint submission form (zero PII fields)."""

    category = forms.ChoiceField(
        choices=Complaint.Category.choices,
        widget=forms.Select(attrs={"class": "form-select"}),
    )
    title = forms.CharField(
        min_length=5,
        max_length=200,
        widget=forms.TextInput(
            attrs={
                "class": "form-control",
                "placeholder": "Brief, descriptive title (do not include your name)",
            }
        ),
    )
    description = forms.CharField(
        min_length=20,
        max_length=10000,
        widget=forms.Textarea(
            attrs={
                "class": "form-control",
                "rows": 6,
                "placeholder": "Describe the incident, dates, locations, and any relevant context...",
            }
        ),
    )

    def clean_title(self):
        return self.cleaned_data["title"].strip()

    def clean_description(self):
        return self.cleaned_data["description"].strip()


class TrackingLookupForm(forms.Form):
    tracking_code = forms.CharField(
        min_length=6,
        max_length=40,
        widget=forms.TextInput(
            attrs={
                "class": "form-control font-monospace",
                "placeholder": "e.g. SV-XXXX-XXXX-XXXX-XXXX",
                "autocomplete": "off",
            }
        ),
    )


class AnonymousReplyForm(forms.Form):
    message = forms.CharField(
        min_length=2,
        max_length=5000,
        widget=forms.Textarea(
            attrs={
                "class": "form-control",
                "rows": 3,
                "placeholder": "Write an anonymous follow-up message to the committee...",
            }
        ),
    )

    def clean_message(self):
        return self.cleaned_data["message"].strip()


class CommitteeLoginForm(forms.Form):
    username = forms.CharField(
        max_length=150,
        widget=forms.TextInput(attrs={"class": "form-control", "autocomplete": "username"}),
    )
    password = forms.CharField(
        widget=forms.PasswordInput(attrs={"class": "form-control", "autocomplete": "current-password"}),
    )


class MFAVerifyForm(forms.Form):
    code = forms.CharField(
        min_length=6,
        max_length=20,
        widget=forms.TextInput(
            attrs={
                "class": "form-control text-center font-monospace fs-5",
                "placeholder": "6-digit code or recovery code",
                "autocomplete": "one-time-code",
            }
        ),
    )


class StatusUpdateForm(forms.Form):
    status = forms.ChoiceField(
        choices=Complaint.Status.choices,
        widget=forms.Select(attrs={"class": "form-select"}),
    )


class CommitteeResponseForm(forms.Form):
    message = forms.CharField(
        min_length=2,
        max_length=5000,
        widget=forms.Textarea(
            attrs={
                "class": "form-control",
                "rows": 4,
                "placeholder": "Write an official response to the anonymous reporter...",
            }
        ),
    )

    def clean_message(self):
        return self.cleaned_data["message"].strip()


class CreateCommitteeUserForm(forms.Form):
    username = forms.CharField(
        min_length=3,
        max_length=150,
        widget=forms.TextInput(attrs={"class": "form-control"}),
    )
    display_alias = forms.CharField(
        min_length=3,
        max_length=80,
        widget=forms.TextInput(
            attrs={"class": "form-control", "placeholder": "e.g. Committee Member A"}
        ),
    )
    role = forms.ChoiceField(
        choices=CommitteeUser.Role.choices,
        widget=forms.Select(attrs={"class": "form-select"}),
    )
    password = forms.CharField(
        widget=forms.PasswordInput(attrs={"class": "form-control"}),
    )

    def clean_username(self):
        username = self.cleaned_data["username"].strip()
        if CommitteeUser.objects.filter(username=username).exists():
            raise forms.ValidationError("A user with this username already exists.")
        return username

    def clean_password(self):
        pwd = self.cleaned_data["password"]
        validate_password(pwd)
        return pwd


class AssignComplaintForm(forms.Form):
    complaint_id = forms.UUIDField(widget=forms.HiddenInput())
    committee_member = forms.ModelChoiceField(
        queryset=CommitteeUser.objects.filter(is_active=True).order_by("display_alias"),
        widget=forms.Select(attrs={"class": "form-select form-select-sm"}),
    )
