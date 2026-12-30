#!/usr/bin/env bash
# Run once in Google Cloud Shell with a dedicated project selected.
set -euo pipefail
project=${1:?Pass the Google Cloud project ID}
number=$(gcloud projects describe "$project" --format='value(projectNumber)')
account="cryptarch-store@$project.iam.gserviceaccount.com"
pool="projects/$number/locations/global/workloadIdentityPools/cryptarch-store"
gcloud services enable --project="$project" chromewebstore.googleapis.com \
  iam.googleapis.com iamcredentials.googleapis.com sts.googleapis.com

gcloud iam service-accounts create cryptarch-store --project="$project"
gcloud iam workload-identity-pools create cryptarch-store --project="$project" --location=global
# Trust only this repository and owner, using the publishing workflow on main.
gcloud iam workload-identity-pools providers create-oidc github \
  --project="$project" --location=global --workload-identity-pool=cryptarch-store \
  --issuer-uri=https://token.actions.githubusercontent.com \
  --attribute-mapping="google.subject=assertion.sub,attribute.repository_id=assertion.repository_id" \
  --attribute-condition="assertion.repository_id=='1507865410' && assertion.repository_owner_id=='56945036' && assertion.ref=='refs/heads/main' && assertion.event_name in ['push','workflow_dispatch'] && ('job_workflow_ref' in assertion ? assertion.job_workflow_ref : assertion.workflow_ref)=='gwimbly03/Cryptarch/.github/workflows/chrome.yml@refs/heads/main'"

gcloud iam service-accounts add-iam-policy-binding "$account" --project="$project" \
  --role=roles/iam.workloadIdentityUser \
  --member="principalSet://iam.googleapis.com/$pool/attribute.repository_id/1507865410"

echo "CWS_SERVICE_ACCOUNT=$account"
echo "CWS_PROVIDER=$pool/providers/github"
