"""A failed tag read must not look like successful inventory with no tags."""

from unittest.mock import patch

import pytest

from tests.cloud.test_cloud_aws_inventory import _FakeS3, _install_fake_boto3, aws_inventory


def _scan(response):
    def read_tags(self, **kwargs):
        if kwargs["Bucket"] == "public-data-lake":
            return {"TagSet": [{"Key": "classification", "Value": "pii"}]}
        if isinstance(response, Exception):
            raise response
        return response

    with _install_fake_boto3(), patch.object(_FakeS3, "get_bucket_tagging", read_tags):
        inventory = aws_inventory.discover_inventory(force=True, include_ec2=False, include_iam=False)
    buckets = {bucket["name"]: bucket for bucket in inventory["buckets"]}
    assert buckets["public-data-lake"]["tags"] == {"classification": "pii"}
    assert "tag_read_status" not in buckets["public-data-lake"]
    warnings = [w for w in inventory["warnings"] if "GetBucketTagging" in w]
    return buckets["private-logs"], warnings, inventory["missing_permissions"]


class _ProviderError(Exception):
    def __init__(self, code, status):
        super().__init__("sensitive provider detail NoSuchTagSet")
        self.response = {"Error": {"Code": code}, "ResponseMetadata": {"HTTPStatusCode": status}}


@pytest.mark.parametrize(
    ("response", "status"),
    [
        (_ProviderError("AccessDenied", 403), "denied"),
        (_ProviderError("SlowDown", 503), "throttled"),
        (_ProviderError("", 429), "throttled"),
        (_ProviderError("InternalError", 500), "unavailable"),
        (TimeoutError("sensitive"), "unavailable"),
        ({}, "unavailable"),
        ({"TagSet": [None]}, "unavailable"),
    ],
)
def test_bucket_tag_failure_keeps_other_inventory_and_reports_incomplete_read(response, status):
    bucket, warnings, missing = _scan(response)
    assert bucket["tags"] == {} and bucket["tag_read_status"] == status
    assert len(warnings) == 1 and f":{status}:" in warnings[0] and "Assessment incomplete" in warnings[0]
    assert "sensitive" not in warnings[0] and "private-logs" not in warnings[0]
    assert any(row["permission"] == "s3:GetBucketTagging" for row in missing) == (status == "denied")


@pytest.mark.parametrize("response", [{"TagSet": []}, _ProviderError("NoSuchTagSet", 404)])
def test_absent_bucket_tags_are_successful_empty_reads(response):
    bucket, warnings, missing = _scan(response)
    assert bucket["tags"] == {} and "tag_read_status" not in bucket
    assert not warnings and not missing
