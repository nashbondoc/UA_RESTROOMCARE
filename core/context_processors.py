from .models import UserProfile, DuplicateRegistrationRequest


def admin_layout_context(request):
    """Expose admin-layout flag and pending verification count to every template."""
    pending_count = 0
    is_admin_layout = False
    user = getattr(request, 'user', None)
    if user and user.is_authenticated and (user.is_superuser or user.is_staff or getattr(getattr(user, 'profile', None), 'role', None) == 'admin'):
        is_admin_layout = True
        try:
            pending_profiles = UserProfile.objects.filter(is_verified=False).exclude(role='admin').count()
            pending_dups = DuplicateRegistrationRequest.objects.filter(status='pending').count()
            pending_count = pending_profiles + pending_dups
        except Exception:
            pending_count = 0

    return {
        'is_admin_layout': is_admin_layout,
        'pending_verifications_count': pending_count,
    }
