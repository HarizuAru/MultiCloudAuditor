import streamlit as st
import pandas as pd
import numpy as np
import boto3
from botocore.exceptions import ClientError
from azure.storage.blob import BlobServiceClient, PublicAccess
import plotly.graph_objects as go
import os

# Streamlit Page Setup
st.set_page_config(
    page_title="Multi-Cloud Auditor & Drift Detector",
    page_icon="🛡️",
    layout="wide"
)

# Shared Styling
st.markdown("""
    <style>
    .compliance-card {
        padding: 20px;
        border-radius: 8px;
        border-left: 6px solid #1F77B4;
        background-color: var(--secondary-background-color, #f8f9fa);
        color: var(--text-color, #000000);
    }
    .pass-text { color: #2CA02C; font-weight: bold; }
    .drift-text { color: #D62728; font-weight: bold; }
    </style>
""", unsafe_allow_html=True)

# 1. Live Audit Retrieval Engine (AWS)
def run_live_aws_audit():
    audit_results = []
    try:
        s3 = boto3.client('s3')
        buckets = s3.list_buckets().get('Buckets', [])
        
        for b in buckets:
            b_name = b['Name']
            
            # Audit Check A: Default SSE Encryption
            try:
                s3.get_bucket_encryption(Bucket=b_name)
                sse_status = "Enabled"
                sse_drift = False
            except ClientError as e:
                sse_status = "Disabled"
                sse_drift = True # Baseline expects AES256 enabled
                
            # Audit Check B: Block Public Access
            try:
                pab = s3.get_public_access_block(Bucket=b_name)
                cfg = pab.get('PublicAccessBlockConfiguration', {})
                if all([cfg.get('BlockPublicAcls'), cfg.get('BlockPublicPolicy')]):
                    pab_status = "Blocked"
                    pab_drift = False
                else:
                    pab_status = "Permissive"
                    pab_drift = True
            except ClientError:
                pab_status = "Not Configured"
                pab_drift = True
                
            # Audit Check C: Versioning Status
            try:
                ver = s3.get_bucket_versioning(Bucket=b_name)
                if ver.get('Status') == 'Enabled':
                    ver_status = "Enabled"
                    ver_drift = False
                else:
                    ver_status = "Disabled"
                    ver_drift = True
            except ClientError:
                ver_status = "Unknown"
                ver_drift = True
                
            audit_results.append({
                "Cloud": "AWS",
                "Resource Name": b_name,
                "Encryption": sse_status,
                "Public Access": pab_status,
                "Versioning": ver_status,
                "Drift Detected": "Yes" if (sse_drift or pab_drift or ver_drift) else "No",
                "Compliance Errors": [err for err, dr in [("Encryption Disabled", sse_drift), ("Public Access Open", pab_drift), ("Versioning Disabled", ver_drift)] if dr]
            })
    except Exception as e:
        st.warning(f"AWS API Access unavailable: {str(e)}. Falling back to Simulated Mode for demonstration.")
        return None
    return audit_results

# 2. Live Audit Retrieval Engine (Azure)
def run_live_azure_audit(connection_string):
    audit_results = []
    try:
        blob_service = BlobServiceClient.from_connection_string(connection_string)
        containers = blob_service.list_containers()
        
        for c in containers:
            c_name = c.name
            container_client = blob_service.get_container_client(c_name)
            props = container_client.get_container_properties()
            
            # Audit Check A: Blob Public Access Config
            is_public = props.public_access is not None
            pub_status = "Container/Blob Public" if is_public else "Private"
            pub_drift = is_public # Baseline expects private (no anonymous access)
            
            audit_results.append({
                "Cloud": "Azure",
                "Resource Name": f"{c_name} (Storage Container)",
                "Encryption": "Enabled (Platform Default)", # Azure mandates platform managed encryption at rest
                "Public Access": pub_status,
                "Versioning": "Not Managed by Auditor",
                "Drift Detected": "Yes" if pub_drift else "No",
                "Compliance Errors": ["Public Access Allowed"] if pub_drift else []
            })
    except Exception as e:
        return None
    return audit_results

# 3. Simulated Demo Fallback Mode (For Portfolio Vetting)
def run_simulated_audit():
    return [
        {
            "Cloud": "AWS",
            "Resource Name": "gridoptima-secure-telemetry-bucket",
            "Encryption": "Enabled",
            "Public Access": "Blocked",
            "Versioning": "Enabled",
            "Drift Detected": "No",
            "Compliance Errors": []
        },
        {
            "Cloud": "AWS",
            "Resource Name": "legacy-temporary-exports",
            "Encryption": "Disabled", # DRIFT!
            "Public Access": "Permissive", # DRIFT!
            "Versioning": "Disabled", # DRIFT!
            "Drift Detected": "Yes",
            "Compliance Errors": ["Encryption Disabled", "Public Access Open", "Versioning Disabled"]
        },
        {
            "Cloud": "Azure",
            "Resource Name": "gridoptima-confidential-logs",
            "Encryption": "Enabled (Platform Default)",
            "Public Access": "Private",
            "Drift Detected": "No",
            "Compliance Errors": []
        },
        {
            "Cloud": "Azure",
            "Resource Name": "public-firmware-assets",
            "Encryption": "Enabled (Platform Default)",
            "Public Access": "Container/Blob Public", # DRIFT!
            "Drift Detected": "Yes",
            "Compliance Errors": ["Public Access Allowed"]
        }
    ]

# UI Header
st.title("🛡️ Multi-Cloud Infrastructure Security Auditor & Drift Detector")
st.write("An autonomous posture assessment engine checking live cloud object-storage configurations against baseline Infrastructure-as-Code (Terraform) security metrics.")

# Sidebar Integration Controls
st.sidebar.header("Cloud Provider Integration")
st.sidebar.write("To test on live resources, enter credential variables here:")
azure_conn = st.sidebar.text_input("Azure Connection String", type="password")

# Run Audits
aws_data = run_live_aws_audit()
azure_data = run_live_azure_audit(azure_conn) if azure_conn else None

audit_data = []
if aws_data is None or (azure_conn and azure_data is None):
    # Live credentials failed or absent, fall back to simulated dataset
    st.sidebar.info("💡 Displaying Simulated System Mode. Populate workspace environment variables to connect live AWS/Azure resources.")
    audit_data = run_simulated_audit()
else:
    # Blend active live sources
    if aws_data:
        audit_data.extend(aws_data)
    if azure_data:
        audit_data.extend(azure_data)

# Process Compliance Ratings & Scores
total_checks_evaluated = 0
total_checks_passed = 0

for resource in audit_data:
    # AWS has 3 audit items (Encryption, Public Block, Versioning), Azure has 1 key parameter (Public Access)
    checks_count = 3 if resource["Cloud"] == "AWS" else 1
    passed = checks_count - len(resource["Compliance Errors"])
    total_checks_evaluated += checks_count
    total_checks_passed += passed

compliance_score = (total_checks_passed / total_checks_evaluated) * 100 if total_checks_evaluated > 0 else 0

# Metric Grid
col1, col2, col3 = st.columns(3)
with col1:
    st.markdown(f"""
        <div class='compliance-card'>
            <strong>Compliance Rating (CR)</strong><br/>
            <h2>{compliance_score:.1f}%</h2>
        </div>
    """, unsafe_allow_html=True)
with col2:
    drift_resources = sum([1 for r in audit_data if r["Drift Detected"] == "Yes"])
    st.markdown(f"""
        <div class='compliance-card' style='border-left-color: #D62728;'>
            <strong>Drift-Exploited Resources</strong><br/>
            <h2>{drift_resources} of {len(audit_data)} Resources</h2>
        </div>
    """, unsafe_allow_html=True)
with col3:
    critical_vulnerabilities = sum([len(r["Compliance Errors"]) for r in audit_data])
    st.markdown(f"""
        <div class='compliance-card' style='border-left-color: #FF7F0E;'>
            <strong>Critical Policy Expositions</strong><br/>
            <h2>{critical_vulnerabilities} Violations</h2>
        </div>
    """, unsafe_allow_html=True)

# Posture Visualizations
st.subheader("Resource Drift & Compliancy Overview")
fig = go.Figure()

for r in audit_data:
    color = "#D62728" if r["Drift Detected"] == "Yes" else "#2CA02C"
    # Show compliance performance per resource
    score = 100 if r["Drift Detected"] == "No" else 0
    fig.add_trace(go.Bar(
        name=r["Resource Name"],
        x=[r["Resource Name"]],
        y=[score],
        marker_color=color,
        hovertemplate=f"Cloud: {r['Cloud']}<br/>Errors: {', '.join(r['Compliance Errors']) if r['Compliance Errors'] else 'None'}<extra></extra>"
    ))

fig.update_layout(
    yaxis=dict(title="Compliance Level (%)", range=[0, 100]),
    xaxis=dict(title="Active Cloud Resources"),
    showlegend=False,
    margin=dict(l=20, r=20, t=10, b=20)
)
st.plotly_chart(fig, use_container_width=True)

# Detailed Status Table
st.subheader("Infrastructure Registry & Drift Details")
display_df = pd.DataFrame(audit_data)

# Format the dataframe rows for interactive rendering
st.dataframe(
    display_df[['Cloud', 'Resource Name', 'Encryption', 'Public Access', 'Versioning', 'Drift Detected']],
    use_container_width=True
)

st.subheader("Actionable Remediation Scripts")
for resource in audit_data:
    if resource["Drift Detected"] == "Yes":
        with st.expander(f"⚠️ Remediate: {resource['Resource Name']} ({resource['Cloud']})"):
            if resource["Cloud"] == "AWS":
                st.code(f"""
# 1. Remediate Public Access Block (AWS S3) [cite: 8]
aws s3api put-public-access-block \\
  --bucket {resource['Resource Name']} \\
  --public-access-block-configuration "BlockPublicAcls=true,IgnorePublicAcls=true,BlockPublicPolicy=true,RestrictPublicBuckets=true"

# 2. Remediate Server-Side Encryption (AES256 Default) [cite: 4]
aws s3api put-bucket-encryption \\
  --bucket {resource['Resource Name']} \\
  --server-side-encryption-configuration '{{"Rules": [{{"ApplyServerSideEncryptionByDefault": {{"SSEAlgorithm": "AES256"}}}}]}}'
                """, language="bash")
            elif resource["Cloud"] == "Azure":
                st.code(f"""
# Remediate Container Public Access Level (Azure CLI) [cite: 5]
az storage container set-permission \\
  --account-name YOUR_STORAGE_ACCOUNT \\
  --name {resource['Resource Name'].split(' ')[0]} \\
  --public-access off
                """, language="bash")
