
import boto3

def check_cloudtrail_multi_region():
    ct = boto3.client('cloudtrail')
    trails = ct.describe_trails().get('trailList', [])
    has_multi = any(t.get('IsMultiRegionTrail') for t in trails)
    return [{
        "id":"CT_MULTI_REGION",
        "service":"cloudtrail",
        "severity":"HIGH",
        "ok": has_multi,
        "msg":"Multi-region CloudTrail configured" if has_multi else "No multi-region CloudTrail"
    }]
