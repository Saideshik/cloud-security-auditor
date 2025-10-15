
import boto3

def _has_public_access_block(s3, bucket):
    try:
        s3.get_public_access_block(Bucket=bucket)
        return True
    except s3.exceptions.NoSuchPublicAccessBlockConfiguration:
        return False

def check_buckets():
    s3 = boto3.client('s3')
    findings = []
    resp = s3.list_buckets()
    for b in resp.get('Buckets', []):
        name = b['Name']

        public_blocked = False
        if _has_public_access_block(s3, name):
            pab = s3.get_public_access_block(Bucket=name)['PublicAccessBlockConfiguration']
            public_blocked = all(pab.get(k, False) for k in ["BlockPublicAcls","IgnorePublicAcls","BlockPublicPolicy","RestrictPublicBuckets"])
        findings.append({"id":"S3_PUBLIC_BLOCK","service":"s3","bucket":name,"severity":"HIGH","ok":public_blocked,
                         "msg": "Public access block enabled" if public_blocked else "Public access block NOT fully enabled"})

        has_enc = False
        try:
            enc = s3.get_bucket_encryption(Bucket=name)
            has_enc = 'ServerSideEncryptionConfiguration' in enc
        except s3.exceptions.ClientError:
            has_enc = False
        findings.append({"id":"S3_ENCRYPTION","service":"s3","bucket":name,"severity":"HIGH","ok":has_enc,
                         "msg":"Default encryption enabled" if has_enc else "No default encryption"})

        ver = s3.get_bucket_versioning(Bucket=name)
        versioning = ver.get('Status') == 'Enabled'
        findings.append({"id":"S3_VERSIONING","service":"s3","bucket":name,"severity":"MED","ok":versioning,
                         "msg":"Versioning enabled" if versioning else "Versioning disabled"})
    return findings
