
import boto3
from datetime import datetime, timezone, timedelta
import csv, io

def _get_credential_report(iam):
    try:
        iam.get_credential_report()
    except iam.exceptions.CredentialReportNotPresentException:
        iam.generate_credential_report()
    except iam.exceptions.CredentialReportExpiredException:
        iam.generate_credential_report()
    report = iam.get_credential_report()
    return list(csv.DictReader(io.StringIO(report['Content'].decode('utf-8'))))

def check_root_mfa_and_usage():
    iam = boto3.client('iam')
    account_summary = iam.get_account_summary()['SummaryMap']
    root_mfa = account_summary.get('AccountMFAEnabled', 0) == 1

    # Default: assume not used recently
    root_used_recently = False
    try:
        cred_report = _get_credential_report(iam)
        root_row = next((r for r in cred_report if r['user'] == '<root_account>'), None)
        if root_row and root_row.get('password_last_used'):
            last_used = datetime.fromisoformat(root_row['password_last_used'].replace('Z','+00:00'))
            root_used_recently = (datetime.now(timezone.utc) - last_used) < timedelta(days=7)
    except Exception:
        # If we cannot get credential report, flag as unknown (not OK) to be safe
        root_used_recently = True

    return [
        {"id":"IAM_ROOT_MFA","service":"iam","severity":"HIGH","ok": root_mfa, "msg":"Root MFA enabled" if root_mfa else "Root MFA NOT enabled"},
        {"id":"IAM_ROOT_USAGE","service":"iam","severity":"HIGH","ok": not root_used_recently, "msg":"Root not used in last 7 days" if not root_used_recently else "Root used recently or unknown"}
    ]

def check_users_mfa_and_keys():
    iam = boto3.client('iam')
    findings = []
    paginator = iam.get_paginator('list_users')
    for page in paginator.paginate():
        for u in page.get('Users', []):
            username = u['UserName']
            mfa = iam.list_mfa_devices(UserName=username)['MFADevices']
            has_mfa = len(mfa) > 0
            findings.append({"id":"IAM_USER_MFA","service":"iam","user":username,"severity":"MED","ok":has_mfa,
                             "msg": f"User {username} has MFA" if has_mfa else f"User {username} missing MFA"})
            keys = iam.list_access_keys(UserName=username)['AccessKeyMetadata']
            for k in keys:
                age_days = (datetime.now(timezone.utc) - k['CreateDate']).days
                if age_days > 90:
                    findings.append({"id":"IAM_KEY_AGE","service":"iam","user":username,"severity":"MED","ok":False,
                                     "msg": f"Access key {k['AccessKeyId']} age {age_days}d > 90"})
    return findings
