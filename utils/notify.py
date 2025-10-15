
import json
import boto3

def notify_if_high(summary: dict, topic_arn: str, s3_uri: str):
    if summary.get("high_failed", 0) > 0:
        sns = boto3.client("sns")
        subject = f"[Cloud Audit] {summary['high_failed']} HIGH failing controls"
        message = json.dumps({"summary": summary, "report": s3_uri})
        sns.publish(TopicArn=topic_arn, Subject=subject, Message=message)
