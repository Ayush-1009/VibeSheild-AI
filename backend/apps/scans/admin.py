from django.contrib import admin

from .models import Finding, FindingFeedback, RemediationChat, Scan


@admin.register(Scan)
class ScanAdmin(admin.ModelAdmin):
    list_display = (
        "id",
        "scan_type",
        "status",
        "readiness_score",
        "user",
        "project",
        "expires_at",
        "created_at",
    )
    list_filter = ("scan_type", "status")
    search_fields = ("id", "target_url", "user__email", "guest_session_key")
    readonly_fields = ("id", "created_at", "updated_at")


@admin.register(Finding)
class FindingAdmin(admin.ModelAdmin):
    list_display = (
        "id",
        "title",
        "source",
        "severity",
        "status",
        "ml_true_positive_prob",
        "is_suppressed_fp",
        "scan",
    )
    list_filter = ("source", "severity", "status", "is_suppressed_fp")
    search_fields = ("title", "cwe_id", "file_path", "rule_id")


@admin.register(FindingFeedback)
class FindingFeedbackAdmin(admin.ModelAdmin):
    list_display = ("id", "finding", "user", "label", "created_at")
    list_filter = ("label",)


@admin.register(RemediationChat)
class RemediationChatAdmin(admin.ModelAdmin):
    list_display = ("id", "finding", "user", "role", "created_at")
    list_filter = ("role",)
