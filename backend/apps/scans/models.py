import uuid
from datetime import timedelta

from django.conf import settings
from django.core.validators import MaxValueValidator, MinValueValidator
from django.db import models
from django.utils import timezone

from apps.projects.models import Project


class Scan(models.Model):
    class ScanType(models.TextChoices):
        URL = "URL", "Live URL Posture Audit"
        GITHUB = "GITHUB", "Public GitHub Repository"
        ZIP = "ZIP", "ZIP Archive Upload"
        DUAL = "DUAL", "Dual-Mode (URL + Code)"

    class Status(models.TextChoices):
        PENDING = "PENDING", "Pending"
        RUNNING = "RUNNING", "Running"
        COMPLETED = "COMPLETED", "Completed"
        FAILED = "FAILED", "Failed"

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    project = models.ForeignKey(
        Project,
        on_delete=models.CASCADE,
        null=True,
        blank=True,
        related_name="scans",
    )
    user = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        on_delete=models.CASCADE,
        null=True,
        blank=True,
        related_name="scans",
    )
    guest_session_key = models.CharField(
        max_length=128,
        null=True,
        blank=True,
        db_index=True,
    )
    target_url = models.URLField(max_length=500, blank=True, default="")
    scan_type = models.CharField(
        max_length=16,
        choices=ScanType.choices,
        default=ScanType.GITHUB,
    )
    status = models.CharField(
        max_length=16,
        choices=Status.choices,
        default=Status.PENDING,
        db_index=True,
    )
    progress_stage = models.CharField(
        max_length=80,
        blank=True,
        default="Queued",
    )
    readiness_score = models.SmallIntegerField(
        null=True,
        blank=True,
        validators=[MinValueValidator(0), MaxValueValidator(100)],
    )
    summary_json = models.JSONField(default=dict, blank=True)
    expires_at = models.DateTimeField(null=True, blank=True, db_index=True)
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        ordering = ["-created_at"]
        indexes = [
            models.Index(fields=["user", "-created_at"]),
            models.Index(fields=["guest_session_key", "expires_at"]),
        ]

    @property
    def is_guest(self) -> bool:
        return self.user_id is None and bool(self.guest_session_key)

    def save(self, *args, **kwargs) -> None:
        if self.user_id is None and self.guest_session_key and self.expires_at is None:
            hours = int(getattr(settings, "GUEST_SCAN_RETENTION_HOURS", 24))
            self.expires_at = timezone.now() + timedelta(hours=hours)
        super().save(*args, **kwargs)

    def __str__(self) -> str:
        owner = f"user:{self.user_id}" if self.user_id else f"guest:{self.guest_session_key}"
        return f"Scan {self.id} [{self.scan_type}/{self.status}] ({owner})"


class Finding(models.Model):
    class Source(models.TextChoices):
        URL = "URL", "Live URL"
        SAST = "SAST", "Semgrep AST"
        SECRET = "SECRET", "Secret Leak"
        DEP = "DEP", "Dependency CVE"
        SLOPSQUAT = "SLOPSQUAT", "Slopsquatting"

    class Severity(models.TextChoices):
        CRITICAL = "CRITICAL", "Critical"
        HIGH = "HIGH", "High"
        MEDIUM = "MEDIUM", "Medium"
        LOW = "LOW", "Low"
        INFO = "INFO", "Info"

    class Status(models.TextChoices):
        OPEN = "OPEN", "Open"
        VERIFIED_FIXED = "VERIFIED_FIXED", "Verified Fixed"
        FALSE_POSITIVE = "FALSE_POSITIVE", "False Positive"

    scan = models.ForeignKey(
        Scan,
        on_delete=models.CASCADE,
        related_name="findings",
    )
    source = models.CharField(max_length=16, choices=Source.choices, db_index=True)
    rule_id = models.CharField(max_length=160, blank=True, default="")
    title = models.CharField(max_length=255)
    severity = models.CharField(
        max_length=12,
        choices=Severity.choices,
        default=Severity.MEDIUM,
        db_index=True,
    )
    owasp_category = models.CharField(max_length=120, blank=True, default="")
    cwe_id = models.CharField(max_length=32, blank=True, default="")
    file_path = models.CharField(max_length=500, blank=True, default="")
    line_number = models.PositiveIntegerField(null=True, blank=True)
    redacted_snippet = models.TextField(blank=True, default="")
    ml_true_positive_prob = models.FloatField(
        null=True,
        blank=True,
        validators=[MinValueValidator(0.0), MaxValueValidator(1.0)],
    )
    is_suppressed_fp = models.BooleanField(default=False, db_index=True)
    plain_english_summary = models.TextField(blank=True, default="")
    recommended_ai_tool = models.CharField(max_length=120, blank=True, default="")
    target_file_hint = models.CharField(max_length=500, blank=True, default="")
    safe_fix_prompt = models.TextField(blank=True, default="")
    unified_diff = models.TextField(blank=True, default="")
    status = models.CharField(
        max_length=20,
        choices=Status.choices,
        default=Status.OPEN,
        db_index=True,
    )
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        ordering = ["is_suppressed_fp", "-created_at"]
        indexes = [
            models.Index(fields=["scan", "severity", "status"]),
        ]

    def __str__(self) -> str:
        return f"[{self.severity}] {self.title} ({self.source})"


class FindingFeedback(models.Model):
    class Label(models.TextChoices):
        CONFIRMED_TP = "CONFIRMED_TP", "Confirmed Issue"
        FALSE_POSITIVE = "FALSE_POSITIVE", "False Positive"
        FIXED = "FIXED", "Verified Fixed"

    finding = models.ForeignKey(
        Finding,
        on_delete=models.CASCADE,
        related_name="feedback",
    )
    user = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        on_delete=models.CASCADE,
        related_name="finding_feedback",
    )
    label = models.CharField(max_length=24, choices=Label.choices)
    notes = models.TextField(blank=True, default="")
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        constraints = [
            models.UniqueConstraint(
                fields=["finding", "user"],
                name="uniq_feedback_per_user_finding",
            )
        ]

    def __str__(self) -> str:
        return f"Feedback {self.label} on finding={self.finding_id} by user={self.user_id}"


class RemediationChat(models.Model):
    class Role(models.TextChoices):
        USER = "user", "User"
        ASSISTANT = "assistant", "Assistant"
        SYSTEM = "system", "System"

    finding = models.ForeignKey(
        Finding,
        on_delete=models.CASCADE,
        related_name="chat_messages",
    )
    user = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name="remediation_chats",
    )
    role = models.CharField(max_length=16, choices=Role.choices)
    content = models.TextField()
    owasp_refs_json = models.JSONField(default=list, blank=True)
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ["created_at"]
        indexes = [
            models.Index(fields=["finding", "created_at"]),
        ]

    def __str__(self) -> str:
        return f"Chat [{self.role}] finding={self.finding_id}"
