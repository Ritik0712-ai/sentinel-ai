# Read-Only AWS Security Posture Assessment — Approval Guide

Sentinel AI's Cloud Security Posture collector (`scripts/collect-cloud-posture.mjs`) runs strictly in **dry-run mode** by default. It **never** creates, modifies, or deletes AWS resources, **never** reads S3 object contents, and **never** calls AWS until `--confirm-readonly` is explicitly passed after owner approval.

## Verified Dry-Run Plan (Zero Account Access Made)
```json
{
  "status": "dry_run",
  "provider": "aws",
  "estimated_read_only_calls": [
    "aws s3api list-buckets (1 call)",
    "aws s3api get-public-access-block (N calls)",
    "aws ec2 describe-security-groups (1 call)",
    "aws iam get-account-summary (1 call)",
    "aws cloudtrail describe-trails (1 call)"
  ],
  "cost_impact": "Free-tier read-only control-plane metadata calls only (no paid services enabled)."
}
```

## Exact Least-Privilege IAM Policy (Attach to Temporary Read-Only Role/User)
```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "SentinelReadOnlyCSPM",
      "Effect": "Allow",
      "Action": [
        "s3:ListAllMyBuckets",
        "s3:GetBucketPublicAccessBlock",
        "s3:GetBucketEncryption",
        "ec2:DescribeSecurityGroups",
        "iam:GetAccountSummary",
        "cloudtrail:DescribeTrails"
      ],
      "Resource": "*"
    }
  ]
}
```

## Steps After Owner Approval
1. Configure a short-lived least-privilege AWS CLI profile (`aws configure --profile sentinel-ro`) — **never** use root keys or paste AWS secrets into chat or Git.
2. Run the authorized read-only metadata collector:
   ```bash
   AWS_PROFILE=sentinel-ro node scripts/collect-cloud-posture.mjs --confirm-readonly > /tmp/aws-posture.json
   ```
3. Review `/tmp/aws-posture.json` to confirm only control-plane posture metadata is present, then import it via **Cloud Security** (`/app/<orgId>/cloud`).
4. Delete `/tmp/aws-posture.json` and revoke/remove the temporary IAM credential afterward.
