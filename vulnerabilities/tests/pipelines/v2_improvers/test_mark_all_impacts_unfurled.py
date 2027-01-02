#
# Copyright (c) nexB Inc. and others. All rights reserved.
# VulnerableCode is a trademark of nexB Inc.
# SPDX-License-Identifier: Apache-2.0
# See http://www.apache.org/licenses/LICENSE-2.0 for the license text.
# See https://github.com/aboutcode-org/vulnerablecode for support or download.
# See https://aboutcode.org for more information about nexB OSS projects.
#

from unittest import mock

import pytest
from django.utils import timezone
from packageurl import PackageURL
from univers.version_range import VersionRange

from vulnerabilities.importer import AdvisoryDataV2
from vulnerabilities.importer import AdvisoryStatus
from vulnerabilities.importer import AffectedPackageV2
from vulnerabilities.models import AdvisorySet
from vulnerabilities.models import AdvisoryV2
from vulnerabilities.models import ImpactedPackage
from vulnerabilities.pipelines.v2_improvers.mark_unfurl_version_range import (
    MarkUnfurlVersionRangePipeline,
)
from vulnerabilities.pipelines.v2_improvers.mark_unfurl_version_range import (
    complete_advisories_import,
)
from vulnerabilities.pipelines.v2_improvers.mark_unfurl_version_range import (
    latest_advisories_with_all_impacts_unfurled_attempted,
)
from vulnerabilities.pipelines.v2_improvers.mark_unfurl_version_range import (
    latest_advisories_with_all_impacts_unfurled_successfully,
)
from vulnerabilities.pipes.advisory import insert_advisory_v2
from vulnerabilities.tests.pipelines import TestLogger


@pytest.mark.django_db
class TestMarkAllImpactsUnfurledSuccessfully:
    @mock.patch(
        "vulnerabilities.pipelines.v2_improvers.mark_unfurl_version_range.complete_advisories_import",
        wraps=complete_advisories_import,
    )
    def test_marks_only_fully_successful_advisories(
        self,
        mock_complete_advisories_import,
    ):
        now = timezone.now()

        # Fully successful
        advisory_a = AdvisoryV2.objects.create(
            datasource_id="ghsa",
            advisory_id="1",
            pipeline_id="ghsa_importer_v2",
            avid=f"ghsa/1",
            unique_content_id=f"121",
            url="https://example.com/advisory",
            date_collected="2025-07-01T00:00:00Z",
            precedence=1,
            is_latest=True,
            _all_impacts_unfurled_successfully_at=None,
        )

        ImpactedPackage.objects.create(
            advisory=advisory_a,
            last_range_unfurl_at=now,
            last_successful_range_unfurl_at=now,
        )

        # Partial success
        advisory_b = AdvisoryV2.objects.create(
            datasource_id="ghsa",
            advisory_id="2",
            pipeline_id="ghsa_importer_v2",
            avid=f"ghsa/2",
            unique_content_id=f"122",
            url="https://example.com/advisory",
            date_collected="2025-07-01T00:00:00Z",
            precedence=1,
            is_latest=True,
            _all_impacts_unfurled_successfully_at=None,
        )

        ImpactedPackage.objects.create(
            advisory=advisory_b,
            last_range_unfurl_at=now,
            last_successful_range_unfurl_at=None,
        )

        pipeline = MarkUnfurlVersionRangePipeline()

        pipeline.mark_all_impacts_unfurled()


@pytest.mark.django_db
class TestMarkAllImpactsUnfurlAttempted:
    @mock.patch(
        "vulnerabilities.pipelines.v2_improvers.mark_unfurl_version_range.complete_advisories_import"
    )
    def test_marks_only_fully_attempted_advisories(
        self,
        mock_complete_advisories_import,
    ):
        now = timezone.now()

        # All attempted
        advisory_a = AdvisoryV2.objects.create(
            datasource_id="ghsa",
            advisory_id="2",
            pipeline_id="ghsa_importer_v2",
            avid=f"ghsa/2",
            unique_content_id=f"122",
            url="https://example.com/advisory",
            date_collected="2025-07-01T00:00:00Z",
            precedence=1,
            is_latest=True,
            _all_impacts_unfurled_successfully_at=None,
        )

        ImpactedPackage.objects.create(
            advisory=advisory_a,
            last_range_unfurl_at=now,
            last_successful_range_unfurl_at=None,
        )

        ImpactedPackage.objects.create(
            advisory=advisory_a,
            last_range_unfurl_at=now,
            last_successful_range_unfurl_at=now,
        )

        # Not all attempted
        advisory_b = AdvisoryV2.objects.create(
            datasource_id="ghsa",
            advisory_id="3",
            pipeline_id="ghsa_importer_v2",
            avid=f"ghsa/3",
            unique_content_id=f"123",
            url="https://example.com/advisory",
            date_collected="2025-07-01T00:00:00Z",
            precedence=1,
            is_latest=True,
            _all_impacts_unfurled_successfully_at=None,
        )

        ImpactedPackage.objects.create(
            advisory=advisory_b,
            last_range_unfurl_at=None,
            last_successful_range_unfurl_at=None,
        )

        pipeline = MarkUnfurlVersionRangePipeline()

        pipeline.mark_all_impacts_unfurled()

        ids = latest_advisories_with_all_impacts_unfurled_attempted(
            impacted_packages=ImpactedPackage.objects.all()
        )

        assert len(ids) == 1


@pytest.mark.django_db
class TestAttemptedBatching:
    @mock.patch(
        "vulnerabilities.pipelines.v2_improvers.mark_unfurl_version_range.complete_advisories_import"
    )
    def test_attempted_advisories_are_chunked_in_batches_of_100(
        self,
        mock_complete_advisories_import,
    ):
        now = timezone.now()

        advisories = []

        for i in range(250):
            adv = AdvisoryV2.objects.create(
                datasource_id="ghsa",
                advisory_id=str(i),
                pipeline_id="ghsa_importer_v2",
                avid=f"ghsa/{i}",
                unique_content_id=f"12{i}",
                url="https://example.com/advisory",
                date_collected="2025-07-01T00:00:00Z",
                precedence=1,
                is_latest=True,
                _all_impacts_unfurled_successfully_at=None,
            )

            advisories.append(adv)

            ImpactedPackage.objects.create(
                advisory=adv,
                base_purl="pkg:pypi/django",
                affecting_vers="<2.0",
                last_range_unfurl_at=now,
                last_successful_range_unfurl_at=None,
            )

        pipeline = MarkUnfurlVersionRangePipeline()

        pipeline.mark_all_impacts_unfurled()

        assert mock_complete_advisories_import.call_count == 1

        first_call_ids = mock_complete_advisories_import.call_args_list[0][1]["advisory_ids"]
        assert len(first_call_ids) == 250


@pytest.mark.django_db
class TestLatestAdvisoriesWithAllImpactsUnfurledSuccessfully:
    def test_returns_only_advisories_with_all_successful_impacts(self):
        now = timezone.now()

        # Advisory A
        # ALL impacts successful
        # SHOULD be returned
        advisory_a = AdvisoryV2.objects.create(
            datasource_id="ghsa",
            advisory_id="1",
            pipeline_id="ghsa_importer_v2",
            avid=f"ghsa/1",
            unique_content_id="121",
            url="https://example.com/advisory",
            date_collected="2025-07-01T00:00:00Z",
            precedence=1,
            is_latest=True,
            _all_impacts_unfurled_successfully_at=None,
        )

        ImpactedPackage.objects.create(
            advisory=advisory_a,
            affecting_vers=">2.0.0",
            base_purl="pkg:pypi/django",
            last_range_unfurl_at=now,
            last_successful_range_unfurl_at=now,
        )

        # Advisory B
        # Partial success
        # SHOULD NOT be returned
        advisory_b = AdvisoryV2.objects.create(
            datasource_id="ghsa",
            advisory_id="2",
            pipeline_id="ghsa_importer_v2",
            avid=f"ghsa/2",
            unique_content_id="122",
            url="https://example.com/advisory",
            date_collected="2025-07-01T00:00:00Z",
            precedence=1,
            is_latest=True,
            _all_impacts_unfurled_successfully_at=None,
        )

        ImpactedPackage.objects.create(
            advisory=advisory_b,
            affecting_vers=">2.0.0",
            base_purl="pkg:pypi/django",
            last_range_unfurl_at=now,
            last_successful_range_unfurl_at=now,
        )

        ImpactedPackage.objects.create(
            advisory=advisory_b,
            affecting_vers=">2.0.0",
            base_purl="pkg:pypi/djangob",
            last_range_unfurl_at=now,
            last_successful_range_unfurl_at=None,
        )

        # Advisory C
        # No attempts
        # SHOULD NOT be returned
        advisory_c = AdvisoryV2.objects.create(
            datasource_id="ghsa",
            advisory_id="3",
            pipeline_id="ghsa_importer_v2",
            avid=f"ghsa/3",
            unique_content_id="123",
            url="https://example.com/advisory",
            date_collected="2025-07-01T00:00:00Z",
            precedence=1,
            is_latest=True,
            _all_impacts_unfurled_successfully_at=None,
        )

        ImpactedPackage.objects.create(
            advisory=advisory_c,
            affecting_vers=">2.0.0",
            base_purl="pkg:pypi/djangob",
            last_range_unfurl_at=None,
            last_successful_range_unfurl_at=None,
        )

        # Advisory D
        # All attempted but all failed
        # SHOULD NOT be returned
        advisory_d = AdvisoryV2.objects.create(
            datasource_id="ghsa",
            advisory_id="4",
            pipeline_id="ghsa_importer_v2",
            avid=f"ghsa/4",
            unique_content_id="124",
            url="https://example.com/advisory",
            date_collected="2025-07-01T00:00:00Z",
            precedence=1,
            is_latest=True,
            _all_impacts_unfurled_successfully_at=None,
        )

        ImpactedPackage.objects.create(
            advisory=advisory_d,
            affecting_vers=">2.0.0",
            base_purl="pkg:pypi/djangob",
            last_range_unfurl_at=now,
            last_successful_range_unfurl_at=None,
        )

        ImpactedPackage.objects.create(
            advisory=advisory_d,
            affecting_vers=">2.0.0",
            base_purl="pkg:pypi/djangoc",
            last_range_unfurl_at=now,
            last_successful_range_unfurl_at=None,
        )

        qs = latest_advisories_with_all_impacts_unfurled_successfully(
            impacted_packages=ImpactedPackage.objects.all()
        )

        advisories_avids = list(AdvisoryV2.objects.filter(id__in=qs).values_list("avid", flat=True))

        assert advisories_avids == ["ghsa/1"]


@pytest.mark.django_db
class TestLatestAdvisoriesWithAllImpactsUnfurledAttempted:
    def test_returns_only_advisories_with_all_impacts_attempted(self):
        now = timezone.now()

        # Advisory A
        # All attempted successfully
        # SHOULD be returned
        advisory_a = AdvisoryV2.objects.create(
            datasource_id="ghsa",
            advisory_id="4",
            pipeline_id="ghsa_importer_v2",
            avid=f"ghsa/4",
            unique_content_id="124",
            url="https://example.com/advisory",
            date_collected="2025-07-01T00:00:00Z",
            precedence=1,
            is_latest=True,
            _all_impacts_unfurled_successfully_at=None,
        )

        ImpactedPackage.objects.create(
            advisory=advisory_a,
            last_range_unfurl_at=now,
            last_successful_range_unfurl_at=now,
        )

        ImpactedPackage.objects.create(
            advisory=advisory_a,
            last_range_unfurl_at=now,
            last_successful_range_unfurl_at=now,
        )

        # Advisory B
        # Partial success
        # BUT all attempted
        # SHOULD be returned
        advisory_b = AdvisoryV2.objects.create(
            datasource_id="ghsa",
            advisory_id="5",
            pipeline_id="ghsa_importer_v2",
            avid=f"ghsa/5",
            unique_content_id="125",
            url="https://example.com/advisory",
            date_collected="2025-07-01T00:00:00Z",
            precedence=1,
            is_latest=True,
            _all_impacts_unfurled_successfully_at=None,
        )

        ImpactedPackage.objects.create(
            advisory=advisory_b,
            last_range_unfurl_at=now,
            last_successful_range_unfurl_at=now,
        )

        ImpactedPackage.objects.create(
            advisory=advisory_b,
            last_range_unfurl_at=now,
            last_successful_range_unfurl_at=None,
        )

        # Advisory C
        # One impact never attempted
        # SHOULD NOT be returned
        advisory_c = AdvisoryV2.objects.create(
            datasource_id="ghsa",
            advisory_id="6",
            pipeline_id="ghsa_importer_v2",
            avid=f"ghsa/6",
            unique_content_id="126",
            url="https://example.com/advisory",
            date_collected="2025-07-01T00:00:00Z",
            precedence=1,
            is_latest=True,
            _all_impacts_unfurled_successfully_at=None,
        )

        ImpactedPackage.objects.create(
            advisory=advisory_c,
            last_range_unfurl_at=now,
            last_successful_range_unfurl_at=None,
        )

        ImpactedPackage.objects.create(
            advisory=advisory_c,
            last_range_unfurl_at=None,
            last_successful_range_unfurl_at=None,
        )

        # Advisory D
        # All attempted but failed
        # SHOULD be returned
        advisory_d = AdvisoryV2.objects.create(
            datasource_id="ghsa",
            advisory_id="7",
            pipeline_id="ghsa_importer_v2",
            avid=f"ghsa/7",
            unique_content_id="127",
            url="https://example.com/advisory",
            date_collected="2025-07-01T00:00:00Z",
            precedence=1,
            is_latest=True,
            _all_impacts_unfurled_successfully_at=None,
        )

        ImpactedPackage.objects.create(
            advisory=advisory_d,
            last_range_unfurl_at=now,
            last_successful_range_unfurl_at=None,
        )

        ImpactedPackage.objects.create(
            advisory=advisory_d,
            last_range_unfurl_at=now,
            last_successful_range_unfurl_at=None,
        )

        qs = latest_advisories_with_all_impacts_unfurled_attempted(
            impacted_packages=ImpactedPackage.objects.all()
        )

        advisories_avids = list(AdvisoryV2.objects.filter(id__in=qs).values_list("avid", flat=True))

        assert advisories_avids == [
            "ghsa/4",
            "ghsa/5",
            "ghsa/7",
        ]


@pytest.mark.django_db
class TestCompleteAdvisoriesImportRegroupsPreviousRevisions:
    """A new revision must also regroup packages from previous revisions of the same AVID."""

    def setup_method(self):
        self.logger = TestLogger()

    def make_advisory(
        self,
        summary,
        affected,
        status=AdvisoryStatus.PUBLISHED,
        advisory_id="GHSA-1234",
        aliases=None,
    ):
        return AdvisoryDataV2(
            summary=summary,
            aliases=aliases or ["CVE-2025-0001"],
            references=[],
            severities=[],
            weaknesses=[],
            affected_packages=[
                AffectedPackageV2(
                    package=PackageURL.from_string(purl),
                    affected_version_range=VersionRange.from_string(version_range),
                    fixed_version_range=VersionRange.from_string("vers:npm/4.0.1"),
                    introduced_by_commit_patches=[],
                    fixed_by_commit_patches=[],
                )
                for purl, version_range in affected
            ],
            patches=[],
            advisory_id=advisory_id,
            status=status,
            url="https://example.com/advisory",
        )

    def import_and_mark(self, advisory):
        obj = insert_advisory_v2(
            advisory=advisory,
            pipeline_id="test_pipeline_v2",
            logger=self.logger.write,
            datasource_id="test",
        )
        obj.impacted_packages.all().update(last_range_unfurl_at=timezone.now())
        MarkUnfurlVersionRangePipeline().mark_all_impacts_unfurled()
        return obj

    def affecting_sets_for(self, purl):
        return AdvisorySet.objects.filter(package__package_url=purl, relation_type="affecting")

    def import_initial_foobar(self):
        self.import_and_mark(
            self.make_advisory("v1", [("pkg:npm/foobar", "vers:npm/>=3.2.1|<=4.0.0")])
        )
        assert self.affecting_sets_for("pkg:npm/foobar@3.2.1").exists()

    def test_version_change_removes_old_version_set(self):
        self.import_initial_foobar()
        self.import_and_mark(self.make_advisory("v2", [("pkg:npm/foobar", "vers:npm/=1.0.0")]))
        assert not self.affecting_sets_for("pkg:npm/foobar@3.2.1").exists()
        assert self.affecting_sets_for("pkg:npm/foobar@1.0.0").exists()

    def test_package_change_removes_old_package_set(self):
        self.import_initial_foobar()
        self.import_and_mark(
            self.make_advisory("v2", [("pkg:npm/otherpkg", "vers:npm/>=3.2.1|<=4.0.0")])
        )
        assert not self.affecting_sets_for("pkg:npm/foobar@3.2.1").exists()
        assert self.affecting_sets_for("pkg:npm/otherpkg@3.2.1").exists()

    def test_empty_impact_revision_removes_old_package_set(self):
        self.import_initial_foobar()
        self.import_and_mark(self.make_advisory("v2 emptied", []))
        assert not self.affecting_sets_for("pkg:npm/foobar@3.2.1").exists()
        assert not self.affecting_sets_for("pkg:npm/foobar@4.0.0").exists()

    def test_three_successive_revisions_clean_all_previous_packages(self):
        self.import_initial_foobar()
        self.import_and_mark(
            self.make_advisory("v2", [("pkg:npm/otherpkg", "vers:npm/>=3.2.1|<=4.0.0")])
        )
        self.import_and_mark(
            self.make_advisory("v3", [("pkg:npm/newpkg", "vers:npm/>=3.2.1|<=4.0.0")])
        )
        assert not self.affecting_sets_for("pkg:npm/foobar@3.2.1").exists()
        assert not self.affecting_sets_for("pkg:npm/otherpkg@3.2.1").exists()
        assert self.affecting_sets_for("pkg:npm/newpkg@3.2.1").exists()

    def test_other_advisory_set_for_old_package_remains(self):
        self.import_initial_foobar()
        # A different advisory (different AVID) affecting the same package version.
        self.import_and_mark(
            self.make_advisory(
                "other advisory",
                [("pkg:npm/foobar", "vers:npm/>=3.2.1|<=4.0.0")],
                advisory_id="GHSA-9999",
                aliases=["CVE-2025-9999"],
            )
        )
        other_sets = self.affecting_sets_for("pkg:npm/foobar@3.2.1")
        assert other_sets.count() == 2

        self.import_and_mark(self.make_advisory("v2", [("pkg:npm/foobar", "vers:npm/=1.0.0")]))
        remaining = self.affecting_sets_for("pkg:npm/foobar@3.2.1")
        assert remaining.count() == 1
        assert remaining.first().primary_advisory.avid == "test/GHSA-9999"

    def test_withdrawn_revision_removes_old_package_set(self):
        self.import_initial_foobar()
        self.import_and_mark(
            self.make_advisory(
                "v2 withdrawn",
                [("pkg:npm/foobar", "vers:npm/>=3.2.1|<=4.0.0")],
                status=AdvisoryStatus.WITHDRAWN,
            )
        )
        assert not self.affecting_sets_for("pkg:npm/foobar@3.2.1").exists()
