
import os
import boto3
from utils.aws import get_regions
from checks.iam_checks import check_root_mfa_and_usage, check_users_mfa_and_keys
from checks.s3_checks import check_buckets
from checks.guardduty_checks import check_guardduty_all_regions
from checks.cloudtrail_checks import check_cloudtrail_multi_region
from utils.report import write_report_s3, summarize
from utils.notify import notify_if_high

def main_run():
    sts = boto3.client('sts')
    account_id = sts.get_caller_identity()['Account']
    regions = get_regions('ec2')

    findings = []
    findings += check_root_mfa_and_usage()
    findings += check_users_mfa_and_keys()
    findings += check_buckets()
    findings += check_guardduty_all_regions(regions)
    findings += check_cloudtrail_multi_region()

    report_bucket = os.environ.get('REPORT_BUCKET', 'CHANGE_ME_BUCKET')
    sns_topic_arn = os.environ.get('SNS_TOPIC_ARN', '')

    s3_uri = write_report_s3(findings, report_bucket, account_id)
    summary = summarize(findings)
    print({"summary": summary, "report": s3_uri})

    if sns_topic_arn:
        notify_if_high(summary, sns_topic_arn, s3_uri)

    return {"ok": True, "summary": summary, "report": s3_uri}

def lambda_handler(event, context):
    return main_run()

if __name__ == "__main__":
    # Local test runner
    result = main_run()
    print(result)
