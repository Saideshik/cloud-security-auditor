
import boto3

def check_guardduty_all_regions(regions):
    findings = []
    for r in regions:
        gd = boto3.client('guardduty', region_name=r)
        dets = gd.list_detectors().get('DetectorIds', [])
        enabled = len(dets) > 0
        findings.append({"id":"GD_ENABLED","service":"guardduty","region":r,"severity":"HIGH","ok":enabled,
                         "msg": f"GuardDuty {'enabled' if enabled else 'NOT enabled'} in {r}"})
    return findings
