import re
from django import forms
from django.contrib.auth.models import User
from django.contrib.auth.forms import PasswordResetForm
from .models import RestroomReport, RestroomLocation, UserProfile
from .utils import normalize_ph_phone


PRIMARY_CATEGORY_CHOICES = [
    ('', '-- Select Category --'),
    ('Plumbing', 'Plumbing'),
    ('Cleanliness', 'Cleanliness'),
    ('Supplies', 'Supplies'),
    ('Damaged Fixtures', 'Damaged Fixtures'),
    ('Other', 'Other'),
]


class RestroomReportForm(forms.ModelForm):
    category = forms.ChoiceField(
        choices=PRIMARY_CATEGORY_CHOICES,
        widget=forms.Select(attrs={
            'class': 'form-select form-control-water',
            'required': 'required'
        })
    )
    photo = forms.ImageField(
        required=True,
        widget=forms.FileInput(attrs={
            'class': 'form-control form-control-water',
            'accept': 'image/*',
            'id': 'report_photo_input',
            'required': 'required'
        }),
        help_text="Required photo evidence of the maintenance or sanitation issue."
    )

    class Meta:
        model = RestroomReport
        fields = ['location', 'category', 'description', 'photo', 'is_urgent']
        widgets = {
            'location': forms.Select(attrs={
                'class': 'form-select form-control-water',
                'required': 'required'
            }),
            'description': forms.Textarea(attrs={
                'class': 'form-control form-control-water',
                'rows': 4,
                'placeholder': 'Provide specific details regarding the issue (e.g. leaking sink, damaged lock, low soap)...',
                'required': 'required'
            }),
            'is_urgent': forms.CheckboxInput(attrs={
                'class': 'form-check-input',
                'id': 'id_is_urgent'
            }),
        }

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.fields['location'].empty_label = "-- Select Restroom Location --"
        self.fields['location'].queryset = RestroomLocation.objects.all().order_by('building', 'floor', 'room_number')


class StudentRegistrationForm(forms.ModelForm):
    role = forms.ChoiceField(
        label="Account Role / Type",
        required=True,
        initial='student',
        choices=(('student', 'Student'), ('professor', 'Teacher / Faculty')),
        widget=forms.RadioSelect(attrs={'class': 'role-radio-input'}),
        error_messages={'required': 'Please choose whether you are registering as a Student or Teacher / Faculty.'}
    )
    first_name = forms.CharField(
        max_length=30,
        required=True,
        widget=forms.TextInput(attrs={
            'class': 'form-control form-control-water',
            'placeholder': 'First Name',
            'autocomplete': 'given-name'
        })
    )
    last_name = forms.CharField(
        max_length=30,
        required=True,
        widget=forms.TextInput(attrs={
            'class': 'form-control form-control-water',
            'placeholder': 'Last Name',
            'autocomplete': 'family-name'
        })
    )
    email = forms.EmailField(
        required=True,
        widget=forms.EmailInput(attrs={
            'class': 'form-control form-control-water',
            'placeholder': 'name@ua.edu.ph',
            'autocomplete': 'email'
        }),
        help_text="Official university email (@ua.edu.ph)"
    )
    student_id = forms.CharField(
        max_length=50,
        required=True,
        widget=forms.TextInput(attrs={
            'class': 'form-control form-control-water',
            'placeholder': 'Student or Employee/Faculty ID Number'
        })
    )
    phone_number = forms.CharField(
        label="Mobile Number",
        max_length=20,
        required=True,
        error_messages={'required': 'Mobile number is required for SMS OTP recovery.'},
        widget=forms.TextInput(attrs={
            'class': 'form-control form-control-water',
            'placeholder': '09XXXXXXXXX or +639XXXXXXXXX',
            'autocomplete': 'tel',
            'inputmode': 'tel',
            'required': 'required',
            'pattern': r'^(09\d{9}|\+639\d{9})$',
            'title': 'Enter a valid Philippine mobile number (09XXXXXXXXX or +639XXXXXXXXX)',
        }),
        help_text="Required for SMS OTP password recovery"
    )
    id_picture = forms.ImageField(
        label="Student ID (Front)",
        required=True,
        widget=forms.FileInput(attrs={
            'class': 'form-control form-control-water',
            'accept': 'image/*',
            'id': 'student_id_picture_front'
        }),
        help_text="Upload the FRONT of your University ID: full name, photo, and ID details must be clear and readable."
    )
    id_picture_back = forms.ImageField(
        label="Student ID (Back)",
        required=True,
        widget=forms.FileInput(attrs={
            'class': 'form-control form-control-water',
            'accept': 'image/*',
            'id': 'student_id_picture_back'
        }),
        help_text="Upload the BACK of your ID: the ID card number or barcode must be clearly legible and match your entered Student or Faculty ID Number."
    )
    password = forms.CharField(
        widget=forms.PasswordInput(attrs={
            'class': 'form-control form-control-water',
            'placeholder': 'Create secure password (min 6 characters)'
        }),
        min_length=6
    )
    confirm_password = forms.CharField(
        widget=forms.PasswordInput(attrs={
            'class': 'form-control form-control-water',
            'placeholder': 'Re-enter password to confirm'
        })
    )

    def __init__(self, *args, **kwargs):
        is_locked_email = kwargs.pop('lock_email', False)
        super().__init__(*args, **kwargs)
        if is_locked_email and (self.initial.get('email') or (self.data and self.data.get('email'))):
            self.fields['email'].widget.attrs['readonly'] = 'readonly'
            self.fields['email'].widget.attrs['style'] = 'background-color: #f1f5f9; cursor: not-allowed;'
            self.fields['email'].help_text = "Verified Google institutional email (@ua.edu.ph) — locked."

    class Meta:
        model = User
        fields = ['first_name', 'last_name', 'email']

    def clean_email(self):
        email = self.cleaned_data.get('email', '').strip().lower()
        if not email.endswith('@ua.edu.ph'):
            raise forms.ValidationError("Registration is restricted to institutional email addresses ending with '@ua.edu.ph'.")
        if len(email) > 150:
            raise forms.ValidationError("This email address is too long to use as an account name.")
        return email

    def clean_student_id(self):
        student_id = self.cleaned_data.get('student_id', '').strip()
        if not student_id:
            raise forms.ValidationError("Student ID is required.")
        clean_target = re.sub(r'[^a-zA-Z0-9]', '', student_id).lower()
        if not clean_target:
            raise forms.ValidationError("Invalid Student ID format.")
        return student_id

    def clean_phone_number(self):
        raw = self.cleaned_data.get('phone_number', '').strip()
        if not raw:
            raise forms.ValidationError("Mobile number is required for SMS OTP recovery.")
        norm = normalize_ph_phone(raw)
        if not norm:
            raise forms.ValidationError("Enter a valid Philippine mobile number (09XXXXXXXXX or +639XXXXXXXXX).")
        return norm

    def clean(self):
        cleaned_data = super().clean()
        password = cleaned_data.get("password")
        confirm_password = cleaned_data.get("confirm_password")
        if password and confirm_password and password != confirm_password:
            self.add_error("confirm_password", "Passwords do not match. Please ensure both fields are identical.")
        return cleaned_data


class InstitutionalPasswordResetForm(PasswordResetForm):
    email = forms.EmailField(
        label="Institutional Email",
        max_length=254,
        widget=forms.EmailInput(attrs={
            'class': 'form-control form-control-water',
            'placeholder': 'name@ua.edu.ph',
            'autocomplete': 'email'
        })
    )

    def clean_email(self):
        email = self.cleaned_data.get('email', '').strip().lower()
        if not email.endswith('@ua.edu.ph'):
            raise forms.ValidationError("Only institutional accounts ending with '@ua.edu.ph' can request password recovery.")
        if not User.objects.filter(email__iexact=email).exists():
            raise forms.ValidationError("No registered account found with this institutional email.")
        return email


class PhoneOTPRequestForm(forms.Form):
    phone_number = forms.CharField(
        label="Registered Philippine Mobile Number",
        max_length=20,
        required=True,
        widget=forms.TextInput(attrs={
            'class': 'form-control form-control-water border-start-0 ps-1',
            'placeholder': '09XXXXXXXXX or +639XXXXXXXXX',
            'autocomplete': 'tel',
            'inputmode': 'tel',
            'id': 'otp_phone_input',
        })
    )

    def clean_phone_number(self):
        raw = self.cleaned_data.get('phone_number', '').strip()
        norm = normalize_ph_phone(raw)
        if not norm:
            raise forms.ValidationError("Please enter a valid Philippine mobile number (09XXXXXXXXX or +639XXXXXXXXX).")
        return norm


class PhoneOTPVerifyResetForm(forms.Form):
    otp_code = forms.CharField(
        label="6-Digit SMS Verification Code",
        max_length=6,
        min_length=6,
        required=True,
        widget=forms.TextInput(attrs={
            'class': 'form-control form-control-water text-center fw-bold',
            'placeholder': '000000',
            'inputmode': 'numeric',
            'autocomplete': 'one-time-code',
            'maxlength': '6',
            'pattern': '[0-9]{6}',
            'id': 'otp_code_input',
            'style': 'letter-spacing: 0.35em; font-size: 1.15rem;',
        })
    )
    new_password = forms.CharField(
        label="New Password",
        min_length=6,
        required=True,
        widget=forms.PasswordInput(attrs={
            'class': 'form-control form-control-water',
            'placeholder': 'Create new password (min 6 characters)',
            'autocomplete': 'new-password',
            'id': 'otp_new_password',
        })
    )
    confirm_password = forms.CharField(
        label="Confirm New Password",
        min_length=6,
        required=True,
        widget=forms.PasswordInput(attrs={
            'class': 'form-control form-control-water',
            'placeholder': 'Re-enter new password',
            'autocomplete': 'new-password',
            'id': 'otp_confirm_password',
        })
    )

    def clean_otp_code(self):
        code = re.sub(r'\s+', '', self.cleaned_data.get('otp_code', ''))
        if not re.fullmatch(r'\d{6}', code):
            raise forms.ValidationError("Please enter a valid 6-digit numeric OTP code.")
        return code

    def clean(self):
        cleaned = super().clean()
        pw1 = cleaned.get('new_password')
        pw2 = cleaned.get('confirm_password')
        if pw1 and pw2 and pw1 != pw2:
            self.add_error('confirm_password', "Passwords do not match. Please enter the same password in both fields.")
        return cleaned
