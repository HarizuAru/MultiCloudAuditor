# Multi-Cloud Posture Auditor & Configuration Drift Detector

A lightweight, automated cloud compliance auditing platform designed to enforce desired state configurations on AWS S3 and Azure Storage services. By comparing active infrastructure API calls with declarative Terraform state files, the application detects security drift, calculates dynamic security scores, and exports precise mitigation controls.

## The Problem: Multi-Cloud Configuration Drift

In enterprise, multi-tenant cloud environments, manual configuration adjustments ("hotfixes" made inside console panels) bypass continuous integration and infrastructure pipelines. This operational divergence, called "Configuration Drift," leads to severe security risks—such as accidental exposure of internal files, unencrypted storage systems, or disabled version retention policies. Identifying and rectifying this multi-platform drift manually is highly labor-intensive and prone to oversight.

## The Solution: Active Out-of-Band Auditing

This engine acts as a safety barrier:

1. **Infrastructure Baselines (Terraform)**: Declares S3 buckets and Storage accounts using high-security criteria (such as explicit Default AES256 Encryption, Public Access Blocks, and object versioning).
2. **Automated Auditing Loop (Python API)**: Calls boto3 and azure-storage-blob to check configurations against the desired baseline in real-time.
3. **Drift Highlight Engine**: Automatically detects differences, lowers the score, and generates precise CLI scripts to remediate the exposed configurations.

## Architectural Performance Logic

The platform calculates an overall system compliance rating (CR) based on configuration metrics:

```
CR = ( Σ(Pi) / N ) × 100%
```

Where:
- **Pi ∈ {0,1}** represents the validation status of checked parameters (e.g., Encryption Enabled = 1, Disabled = 0).
- **N** represents the total number of evaluated properties configured across AWS and Azure environments.

## Local System Installation

### 1. Setup Environment and Active Dependencies

```bash
git clone https://github.com/YOUR_USERNAME/MultiCloudAuditor.git
cd MultiCloudAuditor

# Initialize environment
python -m venv env

# Activate environment (Windows)
env\Scripts\activate

# Activate environment (macOS/Linux)
source env/bin/activate

# Install requirements
pip install -r requirements.txt
```

### 2. Run the Dashboard locally

```bash
streamlit run app.py
```

If you do not specify credentials, the application will run in a structured Mock Mode for demonstration. This allows hiring managers to immediately interact with the system's analytical metrics without requiring active AWS/Azure backend configurations.

## Hosting Globally (100% Free)

This platform is configured to deploy directly to the web using the Streamlit Community Cloud:

1. Push your repository to your GitHub account.
2. Go to share.streamlit.io and log in using your GitHub account credentials.
3. Click New App, and specify your repository name, branch main, and main file path as `app.py`.
4. Click Deploy! Your system is globally accessible in under 2 minutes.

## License

Distributed under the MIT License. See LICENSE for more details.
