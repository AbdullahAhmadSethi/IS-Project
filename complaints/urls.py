from django.urls import path

from . import admin_views, committee_views, demo_views, views

urlpatterns = [
    # Health check
    path("health/", views.health_check, name="health_check"),
    # Anonymous Reporter Portal
    path("", views.landing, name="landing"),
    path("submit/", views.submit_complaint, name="submit_complaint"),
    path("submit/confirmation/", views.submission_confirmation, name="submission_confirmation"),
    path("track/", views.track_complaint, name="track_complaint"),
    # Committee Auth & MFA
    path("committee/login/", committee_views.committee_login, name="committee_login"),
    path("committee/mfa/enroll/", committee_views.mfa_enroll, name="mfa_enroll"),
    path("committee/mfa/verify/", committee_views.mfa_verify, name="mfa_verify"),
    path("committee/logout/", committee_views.committee_logout, name="committee_logout"),
    # Committee Dashboard & Case Detail
    path("committee/dashboard/", committee_views.committee_dashboard, name="committee_dashboard"),
    path(
        "committee/complaints/<uuid:complaint_id>/",
        committee_views.complaint_detail,
        name="complaint_detail",
    ),
    # Administrator Dashboard & Audit Verification
    path("admin-panel/", admin_views.admin_dashboard, name="admin_dashboard"),
    path("admin-panel/users/create/", admin_views.admin_create_user, name="admin_create_user"),
    path(
        "admin-panel/users/<int:user_id>/toggle-role/",
        admin_views.admin_toggle_role,
        name="admin_toggle_role",
    ),
    path(
        "admin-panel/users/<int:user_id>/toggle-active/",
        admin_views.admin_toggle_active,
        name="admin_toggle_active",
    ),
    path(
        "admin-panel/complaints/assign/",
        admin_views.admin_assign_complaint,
        name="admin_assign_complaint",
    ),
    path("admin-panel/audit-verify/", admin_views.admin_audit_verify, name="admin_audit_verify"),
    # Development-only Security Demonstration
    path("security-demo/", demo_views.security_demo, name="security_demo"),
]
