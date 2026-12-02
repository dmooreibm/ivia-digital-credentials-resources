# IBM Verify Identity Access Digital Credentials

This repository contains sample applications demonstrating the implementation of OpenID for Verifiable Credentials (OID4VC) using IBM Verify Identity Access Digital Credentials.

The demo covers the end-to-end flow of issuing and verifying digital credentials: a DMV issues a digital driver's licence, a Bank verifies that credential to open an account, and an HR portal issues an employment credential.

## Applications

The three sample web applications each connect to a shared IBM Verify Identity Access Digital Credentials deployment running locally or in OpenShift.

| App | Description | Local URL |
|-----|-------------|-----------|
| `dmv-app` | Issues digital driver's licences | `https://localhost:8090` |
| `bank-app` | Verifies digital credentials to open accounts | `https://localhost:8091` |
| `hr-portal` | Issues employment credentials | `https://localhost:8092` |

## Deployment modes

The deploy scripts support two modes:

| Mode | Flag | DC Agency | Extra setup required |
|------|------|-----------|----------------------|
| **SaaS** (recommended) | `--saas-only` | Hosted by IBM Verify SaaS — not deployed locally | None beyond the IBM Verify tenant |
| **Self-hosted DC** | *(omit flag)* | Runs as local Docker containers / OpenShift pods | IVIADC license key + `config.yaml` |

`--saas-only` is the recommended path for most users. It requires only an IBM Verify tenant and skips all DC agency container setup.

## Prerequisites

### IBM Verify tenant

Sign up for a free trial: [https://www.ibm.com/account/reg/us-en/signup?formid=urx-30041](https://www.ibm.com/account/reg/us-en/signup?formid=urx-30041)

In your tenant, go to **Security → API access** and create a bootstrap API client. The deploy script uses this client to provision all required IBM Verify objects (OIDC applications, API clients, and FIDO2 relying parties) automatically on every deploy and removes them on undeploy — no further manual configuration is required. Each application can optionally be pointed at a different tenant.

Note the client ID — you will be prompted for the client secret at deploy time.

### IVIADC license key *(self-hosted DC mode only)*

> Skip this section if you are using `--saas-only`.

An IVIADC license key is required to run the IBM Verify Identity Access Digital Credentials product container. Obtain one from the [IBM Verify trial page](https://isva-trial.verify.ibm.com/) by clicking the **Digital Credentials Code** download button.

You will supply this key during First-Time Setup (see step 3 below).

### Local tooling

- Docker and Docker Compose
- Python 3.x
- `jq`
- *(OpenShift only)* `oc`, `kubectl`, and an IBM Cloud API key for the container registry; the cluster must have egress communication enabled on port 443 to your IBM Verify tenant

## First-Time Setup

**1. Clone the repository**

```bash
git clone git@github.com:ibm-verify/ivia-digital-credentials-resources.git
cd ivia-digital-credentials-resources
```

**2. Set up a Python virtual environment**

```bash
python3 -m venv venv
source venv/bin/activate   # Windows: venv\Scripts\activate
pip install -r requirements.txt
```

**3. Build the Docker images**

```bash
./build.sh
```

> Re-run `./build.sh` whenever you make changes to the DMV, Bank, or HR portal source code.

**4. *(Self-hosted DC mode only)* Configure the IVIADC license key**

> Skip this step if you are using `--saas-only`.

```bash
cp dc-agency/docker/config/config.template dc-agency/docker/config/config.yaml
sed -i.bak 's#LICENSE_PLACEHOLDER#<your-license-key>#' dc-agency/docker/config/config.yaml
rm -f dc-agency/docker/config/config.yaml.bak
```

This step is required once. The IVIADC product container will not start without a valid license key in `config.yaml`.

## Deploy & Undeploy

### Local — SaaS mode (recommended)

No DC agency setup is required. Pass `--saas-only` and supply your IBM Verify SaaS tenant URL as the DC agency base URL.

```bash
# Deploy
./deploy_locally.sh deploy --saas-only \
    --dmv-verify-base-url https://<tenant-hostname> \
    --dmv-verify-bootstrap-client-id <client-id>

# Undeploy
./deploy_locally.sh undeploy --saas-only \
    --dmv-verify-base-url https://<tenant-hostname> \
    --dmv-verify-bootstrap-client-id <client-id>
```

### Local — self-hosted DC mode

Requires the license key and `config.yaml` from step 4 above. The script starts the DC agency containers automatically before the web apps.

```bash
# Deploy
./deploy_locally.sh deploy \
    --dmv-verify-base-url https://<tenant-hostname> \
    --dmv-verify-bootstrap-client-id <client-id>

# Undeploy
./deploy_locally.sh undeploy \
    --dmv-verify-base-url https://<tenant-hostname> \
    --dmv-verify-bootstrap-client-id <client-id>
```

### OpenShift — SaaS mode (recommended)

Before deploying, create an image pull secret and push the built images to your container registry:

```bash
# Create an image pull secret (required once per project)
./deploy_openshift.sh create-secret \
    --registry <registry-url> \
    --docker-username <username> \
    --docker-password <password> \
    [project-name]
# If using icr.io (IBM Cloud Container Registry):
./deploy_openshift.sh create-secret \
    --registry icr.io \
    --docker-username iamapikey \
    --docker-password <your-ibm-cloud-api-key> \
    [project-name]

# Push images to registry
./deploy_openshift.sh push \
    --registry <registry-url> \
    --registry-namespace <registry-namespace> \
    [project-name]

# Deploy
./deploy_openshift.sh deploy \
    --registry <registry-url> \
    --registry-namespace <registry-namespace> \
    --dmv-verify-base-url https://<tenant-hostname> \
    --dmv-verify-bootstrap-client-id <client-id> \
    --apps-domain <your-apps-domain> \
    [project-name]

# Undeploy
./deploy_openshift.sh undeploy \
    --dmv-verify-base-url https://<tenant-hostname> \
    --dmv-verify-bootstrap-client-id <client-id> \
    [project-name]
```

### OpenShift — self-hosted DC mode

Same as SaaS mode above but omit `--saas-only`. You will be prompted for Postgres and DC agency admin secrets during deploy.

See `./deploy_openshift.sh --help` for the full flag reference including the `build` and `create-secret` commands.

### Notes

- `--apps-domain` sets the hostname suffix for OpenShift app routes (e.g. `apps.mycluster.example.com`). Omit it to let OpenShift generate route hostnames automatically.
- Client secrets are prompted interactively if not supplied inline.
- `undeploy` tears down all IBM Verify objects provisioned at deploy time, as well as stopping the containers.
- Always `undeploy` before `deploy` to ensure a clean state.

## Mobile Connectivity (local deployment only)

When running locally, the mobile wallet app must be able to reach the `iviadcgw` container directly to complete the credential issuance flow. In most local network setups this is not possible because mobile devices cannot resolve Docker container hostnames.

Possible workarounds:

- Use a mobile emulator running on the same machine as Docker
- Configure network port forwarding and local DNS resolution
- Use the **Add to a wallet on this device** link when viewing the QR code if the wallet app is on the same machine

## Troubleshooting

- **Always `undeploy` before `deploy`** to get a clean instance of all services and IBM Verify objects.
- Check container logs for errors:
  ```bash
  docker logs iviadcgw
  docker logs dmv-app
  docker logs bank-app
  docker logs hr-portal
  ```
- Ensure no other services are occupying ports 8090, 8091, or 8092.
- For OpenShift, verify you are logged in to your cluster (`oc whoami`) and that the image pull secret exists before deploying.
- Run `./deploy_locally.sh --help` or `./deploy_openshift.sh --help` for the full flag reference.

## Try It Out

Once deployed, run through the end-to-end demo:

1. Open the **DMV app** (`https://localhost:8090` or your OpenShift route), log in, and issue yourself a digital driver's licence.
2. Open the **Bank app** (`https://localhost:8091`) and start opening a new account — when prompted, present your digital driver's licence to verify your identity.
3. Open the **HR portal** (`https://localhost:8092`), log in, and issue yourself an employment credential.
4. Return to the **Bank app** (`https://localhost:8091`) and apply for a loan using your proof of income/employment credential.
