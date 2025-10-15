
import boto3

def get_session():
    return boto3.Session()

def get_regions(service: str = "ec2"):
    ec2 = boto3.client("ec2")
    resp = ec2.describe_regions(AllRegions=False)
    return [r["RegionName"] for r in resp["Regions"]]
