from django.urls import path

from . import views

urlpatterns = [
    path("", views.home_view, name="home"),
    path("dashboard/", views.dashboard_view, name="dashboard"),
    path(
        "dashboard/projects/create/",
        views.dashboard_create_project_view,
        name="dashboard_create_project",
    ),
    path("projects/<int:pk>/verify/", views.project_verify_view, name="project_verify"),
    path("projects/<int:pk>/delete/", views.project_delete_view, name="project_delete"),
    path(
        "projects/<int:pk>/verify-check/",
        views.project_verify_htmx,
        name="project_verify_htmx",
    ),
    path("scans/<uuid:pk>/", views.scan_detail_view, name="scan_detail"),
    path("scans/<uuid:pk>/delete/", views.scan_delete_view, name="scan_delete"),
    path("scans/<uuid:pk>/save-project/", views.scan_save_as_project_view, name="scan_save_as_project"),
    path("scans/<uuid:pk>/report/", views.scan_report_view, name="scan_report"),
    path("scans/<uuid:pk>/status/", views.scan_status_partial, name="scan_status_partial"),
    path(
        "scans/<uuid:pk>/findings-partial/",
        views.scan_findings_partial,
        name="scan_findings_partial",
    ),
    path(
        "scans/<uuid:pk>/findings/<int:finding_id>/feedback/",
        views.finding_feedback_partial,
        name="finding_feedback_partial",
    ),
    path(
        "scans/<uuid:pk>/findings/<int:finding_id>/reverify/",
        views.finding_reverify_partial,
        name="finding_reverify_partial",
    ),
    path(
        "api/v1/findings/<int:finding_id>/chat/history/",
        views.finding_chat_history_api,
        name="finding_chat_history_api",
    ),
    path(
        "api/v1/scans/<uuid:pk>/chat/stream/",
        views.scan_chat_stream_api,
        name="scan_chat_stream_api",
    ),
    path(
        "api/v1/findings/<int:finding_id>/chat/stream/",
        views.finding_chat_stream_api,
        name="finding_chat_stream_api",
    ),
    path("api/v1/guest-scans/", views.guest_scan_create_api, name="guest_scan_create_api"),
    path("api/v1/projects/", views.projects_collection_api, name="projects_collection_api"),
    path("api/v1/projects/<int:pk>/", views.project_detail_api, name="project_detail_api"),
    path("api/v1/projects/<int:pk>/verify/", views.project_verify_api, name="project_verify_api"),
    path("api/v1/projects/<int:pk>/scans/", views.project_scan_create_api, name="project_scan_create_api"),
    path(
        "api/v1/projects/<int:pk>/scans/upload-zip/",
        views.project_scan_upload_zip_api,
        name="project_scan_upload_zip_api",
    ),
    path("api/v1/scans/<uuid:pk>/", views.scan_detail_api, name="scan_detail_api"),
    path("api/v1/scans/<uuid:pk>/findings/", views.scan_findings_api, name="scan_findings_api"),
]
