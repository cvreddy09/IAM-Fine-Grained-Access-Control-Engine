from __future__ import annotations
from typing import List


def split_csv(value: str) -> List[str]:
    if not value:
        return []
    return [v.strip() for v in value.split(",") if v.strip()]


def to_arn(service: str, account_id: str, region: str, resource: str) -> str:
    """
    Convert a short resource string into an ARN.
    Examples:
      dynamodb + table/ICR-* -> arn:aws:dynamodb:us-east-1:1111:table/ICR-*
      s3 + bucket/my-bucket/* -> arn:aws:s3:::my-bucket/*
    """
    if service == "s3":
        res = resource.replace("bucket/", "")
        return f"arn:aws:s3:::{res}"

    return f"arn:aws:{service}:{region}:{account_id}:{resource}"
