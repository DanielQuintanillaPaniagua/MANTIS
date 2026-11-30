"""Access-control tests: every dashboard page except login must require authentication."""

from django.contrib.auth import get_user_model
from django.test import TestCase
from django.urls import reverse

from apps.reports.models import ReportRecord
from apps.scans.models import Scan
from apps.targets.models import TargetRecord

LOGIN_URL = "/login/"


class AuthRequiredTest(TestCase):
    """Regression: target_new/edit/delete and report_download used to be public."""

    def setUp(self):
        self.target = TargetRecord.objects.create(
            name="Lab", base_url="http://127.0.0.1:8000", spec_path="x.json", authorized=True
        )
        self.scan = Scan.objects.create(
            spec_path="dummy.json", identity_a="a", identity_b="b", status="completed"
        )
        self.report = ReportRecord.objects.create(
            scan=self.scan, format="json", file_path="/nonexistent/report.json"
        )

    def _assert_redirects_to_login(self, response):
        self.assertEqual(response.status_code, 302)
        self.assertTrue(response["Location"].startswith(LOGIN_URL))

    def test_anonymous_cannot_use_target_views(self):
        for name, args in (
            ("targets:list", ()),
            ("targets:new", ()),
            ("targets:edit", (self.target.pk,)),
            ("targets:delete", (self.target.pk,)),
        ):
            with self.subTest(view=name):
                self._assert_redirects_to_login(self.client.get(reverse(name, args=args)))

    def test_anonymous_cannot_modify_targets(self):
        response = self.client.post(
            reverse("targets:new"),
            {"name": "Evil", "base_url": "http://x.test", "authorized": True},
        )
        self._assert_redirects_to_login(response)
        self.assertFalse(TargetRecord.objects.filter(name="Evil").exists())

        self._assert_redirects_to_login(
            self.client.post(reverse("targets:delete", args=(self.target.pk,)))
        )
        self.assertTrue(TargetRecord.objects.filter(pk=self.target.pk).exists())

    def test_anonymous_cannot_download_reports(self):
        self._assert_redirects_to_login(
            self.client.get(reverse("reports:download", args=(self.report.pk,)))
        )

    def test_logout_requires_post_and_redirects_to_login(self):
        user = get_user_model().objects.create_user("operator", password="test-pass-123")
        self.client.force_login(user)
        self.assertEqual(self.client.get(reverse("logout")).status_code, 405)
        response = self.client.post(reverse("logout"))
        self.assertRedirects(response, LOGIN_URL, fetch_redirect_response=False)
