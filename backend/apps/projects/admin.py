from django.contrib import admin

from .models import Project


@admin.register(Project)
class ProjectAdmin(admin.ModelAdmin):
    list_display = (
        "id",
        "name",
        "user",
        "website_url",
        "is_domain_verified",
        "repo_source_type",
        "updated_at",
    )
    list_filter = ("is_domain_verified", "repo_source_type")
    search_fields = ("name", "website_url", "github_repo_url", "user__email")
    readonly_fields = ("verification_token", "verified_at", "created_at", "updated_at")
