from django.conf import settings
from django.db import models
from django.db.models import Q

from .verification_service import generate_verification_token


class Project(models.Model):
    class RepoSourceType(models.TextChoices):
        NONE = "NONE", "Live URL Only"
        GITHUB_PUBLIC = "GITHUB_PUBLIC", "Public GitHub Repository"
        ZIP_UPLOAD = "ZIP_UPLOAD", "Uploaded ZIP Archive"

    user = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        on_delete=models.CASCADE,
        related_name="projects",
    )
    name = models.CharField(max_length=160)
    website_url = models.URLField(max_length=500, blank=True, default="")
    verification_token = models.CharField(
        max_length=64,
        default=generate_verification_token,
        editable=False,
    )
    is_domain_verified = models.BooleanField(default=False)
    verified_at = models.DateTimeField(null=True, blank=True)
    github_repo_url = models.URLField(max_length=500, blank=True, default="")
    repo_source_type = models.CharField(
        max_length=24,
        choices=RepoSourceType.choices,
        default=RepoSourceType.NONE,
    )
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        ordering = ["-updated_at"]
        constraints = [
            models.UniqueConstraint(
                fields=["user", "website_url"],
                condition=~Q(website_url=""),
                name="uniq_user_nonempty_website_url",
            )
        ]
        indexes = [
            models.Index(fields=["user", "-created_at"]),
        ]

    def __str__(self) -> str:
        return f"{self.name} ({self.user_id})"

    def clean_url_value(self) -> None:
        if self.website_url:
            self.website_url = self.website_url.strip().rstrip("/")
        if self.github_repo_url:
            self.github_repo_url = self.github_repo_url.strip().rstrip("/")

    def save(self, *args, **kwargs) -> None:
        self.clean_url_value()
        super().save(*args, **kwargs)
