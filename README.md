
# Cloud Security Auditor (AWS) — Python + Boto3 + Lambda

Audit **IAM**, **S3**, **GuardDuty**, and **CloudTrail** across regions. Generate reports to **S3**, log a summary to **CloudWatch**, and send **SNS** alerts when high-severity issues are found. Designed to run on a schedule with **EventBridge** (serverless) or locally as a CLI for testing.

> Quick start: Deploy the Lambda, set env vars `REPORT_BUCKET` and `SNS_TOPIC_ARN`, and create an EventBridge rule `rate(1 day)`.

## Features
- IAM checks: root MFA/usage, users MFA, access key age, (starter for admin/wildcard policies)
- S3 checks: public access block, default encryption, versioning
- GuardDuty: enabled status in all regions
- CloudTrail: multi‑region trail present
- Reports to S3 (`reports/<account>/<timestamp>/report.json`), SNS notifications on high failures
- Least‑privilege IAM role for Lambda

## Architecture
- **EventBridge** → **Lambda (Python 3.12)** → **S3 report** + **CloudWatch Logs** + **SNS Alert**
- Optional: CloudWatch custom metrics, Security Hub, multi‑account via AWS Organizations

## Repo Layout
```
cloud-security-auditor/
  lambda_handler.py
  checks/
    iam_checks.py
    s3_checks.py
    guardduty_checks.py
    cloudtrail_checks.py
  utils/
    aws.py
    report.py
    notify.py
  requirements.txt
  tests/
    test_smoke.py
  README.md
  LICENSE
```

## Deployment (Console)
1. Create **S3** bucket for reports (e.g., `your-report-bucket`).
2. Create **SNS topic** and subscribe your email.
3. Create **IAM Role** for Lambda:
   - Attach **AWSLambdaBasicExecutionRole** and **ReadOnlyAccess**.
   - Add inline policy (replace ARNs):
```json
{
  "Version": "2012-10-17",
  "Statement": [
    {"Effect":"Allow","Action":["sns:Publish"],"Resource":"arn:aws:sns:REGION:ACCOUNT_ID:YourTopic"},
    {"Effect":"Allow","Action":["s3:PutObject"],"Resource":"arn:aws:s3:::your-report-bucket/reports/*"}
  ]
}
```
4. Create **Lambda** (Python 3.12). Upload zip, set env vars:
   - `REPORT_BUCKET = your-report-bucket`
   - `SNS_TOPIC_ARN = arn:aws:sns:REGION:ACCOUNT_ID:YourTopic`
5. Create **EventBridge** schedule rule: `rate(1 day)` → target your Lambda.

## Local Run (CLI)
- Ensure your AWS credentials are configured (e.g., via `aws configure`).
- Create a virtualenv and install deps (`pip install -r requirements.txt`).
- Run:
```bash
python lambda_handler.py
```
It will print a summary. S3 upload and SNS require valid permissions from your environment.

## Roadmap
- [ ] Add CloudWatch custom metrics and dashboard
- [ ] Expand IAM admin/wildcard policy detection
- [ ] Add Security Hub + AWS Config integration
- [ ] Multi‑account support via AssumeRole
- [ ] HTML report with severity badges

## License
MIT
