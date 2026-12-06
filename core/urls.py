from django.urls import path
from . import views

urlpatterns = [
    # 1. Authentication & Portal Access
    path('', views.login_view, name='login'),
    path('login/', views.login_view, name='login_alias'),
    path('admin-portal/login/', views.admin_login_view, name='admin_login'),
    path('logout/', views.logout_view, name='logout'),

    # 2. Student Registration & Verification
    path('register/', views.register_view, name='register'),
    path('verify-student/<int:profile_id>/<str:action>/', views.verify_student, name='verify_student'),
    path('verify-duplicate/<int:req_id>/<str:action>/', views.verify_duplicate, name='verify_duplicate'),
    path('media-asset/duplicate/<int:req_id>/id/<str:side>/', views.duplicate_id_photo_view, name='duplicate_id_photo'),

    # 3. Incident Reporting
    path('dashboard/', views.dashboard, name='dashboard'),
    path('submit/', views.submit_report, name='submit_report'),
    path('report/', views.submit_report, name='report_station'),
    path('media-asset/report/<int:report_id>/photo/', views.report_photo_view, name='report_photo'),
    path('media-asset/profile/<int:profile_id>/id/<str:side>/', views.profile_id_photo_view, name='profile_id_photo'),

    # 4. Maintenance Management & Administration
    path('admin-dashboard/', views.admin_dashboard, name='admin_dashboard'),
    path('verifications/', views.admin_verifications_view, name='admin_verifications'),
    path('update-status/<int:report_id>/', views.update_report_status, name='update_status'),
    path('control-center/security-flags/', views.security_flags_view, name='security_flags'),
    path('control-center/qr-stations/', views.qr_stations_view, name='qr_stations'),
    path('control-center/qr-stations/add/', views.add_custom_restroom_qr, name='add_custom_restroom_qr'),
    path('control-center/qr-stations/<int:loc_id>/delete/', views.delete_restroom_qr, name='delete_restroom_qr'),
    path('qr-verify/', views.qr_verify_view, name='qr_verify'),
    path('review-suspicious/<int:log_id>/', views.mark_suspicious_reviewed, name='mark_suspicious_reviewed'),
    path('audit-logs/', views.audit_logs_view, name='audit_logs'),

    # 5. Account Recovery (Mobile Number SMS OTP Password Reset Workflow)
    path('password-reset/', views.password_reset_otp_request_view, name='password_reset'),
    path('password-reset/verify/', views.password_reset_otp_verify_view, name='password_reset_verify'),
    path('password-reset/resend/', views.password_reset_otp_resend_view, name='password_reset_resend'),
    path('password-reset/done/', views.CustomPasswordResetDoneView.as_view(), name='password_reset_done'),
    path('password-reset-confirm/<uidb64>/<token>/', views.CustomPasswordResetConfirmView.as_view(), name='password_reset_confirm'),
    path('password-reset-complete/', views.CustomPasswordResetCompleteView.as_view(), name='password_reset_complete'),
]
