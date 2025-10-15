
import json
from datetime import datetime, timezone
import boto3

def write_report_s3(findings, bucket: str, account_id: str) -> str:
    ts = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H%M%SZ")
    s3 = boto3.client("s3")
    key = f"reports/{account_id}/{ts}/report.json"
    body = json.dumps(findings, indent=2).encode("utf-8")
    s3.put_object(Bucket=bucket, Key=key, Body=body)
    return f"s3://{bucket}/{key}"

def summarize(findings):
    total = len(findings)
    failed = sum(1 for f in findings if not f.get("ok", True))
    high_failed = sum(1 for f in findings if (not f.get("ok", True)) and f.get("severity") == "HIGH")
    return {"total": total, "failed": failed, "high_failed": high_failed}
