#!/usr/bin/env python3

"""
This script is used to create the .env file for an onpremise verifiable
credentials environment.
"""

import json
import os
import subprocess
import sys
import urllib.parse
from typing import Any

# ── HTTP via curl ─────────────────────────────────────────────────────────────
#
# All HTTPS calls go through curl rather than Python requests/urllib3/LibreSSL.
# Some IBM Verify SaaS endpoints (e.g. *.ite4.idng.ibmcloudsecurity.com) send a
# TLS 1.3 HelloRetryRequest that LibreSSL 2.8.3 (macOS system Python) mishandles,
# raising TLSV1_ALERT_INTERNAL_ERROR.  curl uses macOS SecureTransport and is
# unaffected.  CUSTOM_CA_PATH is forwarded as --cacert for on-prem self-signed certs.

def _get_cacert_arg():
    """Return ['--cacert', path] when CUSTOM_CA_PATH is set, else []."""
    custom_ca = os.environ.get('CUSTOM_CA_PATH')
    if custom_ca and os.path.exists(custom_ca):
        print(f"Using custom CA certificate from: {custom_ca}")
        return ['--cacert', custom_ca]
    return []


class _CurlResponse:
    """Minimal requests.Response-alike so existing call-sites need no changes."""
    def __init__(self, status_code: int, text: str):
        self.status_code = status_code
        self.text = text
        self._json_cache = None

    def json(self):
        if self._json_cache is None:
            self._json_cache = json.loads(self.text)
        return self._json_cache


class _CurlSession:
    """Drop-in for requests.Session — every method dispatches to curl."""

    def _request(self, method: str, url: str, headers: dict = None,
                 data=None, json_body=None, params=None, verify=None) -> _CurlResponse:
        # verify is accepted but ignored — curl uses --cacert from _get_cacert_arg() instead
        if params:
            url = url + "?" + urllib.parse.urlencode(params)
        cmd = ["curl", "-s", "-w", "\n%{http_code}", "-X", method, url] + _get_cacert_arg()
        if _DEBUG:
            # -D - dumps response headers to stdout before the body
            cmd += ["-D", "-"]
        has_content_type = headers and any(k.lower() == "content-type" for k in headers)
        if headers:
            for k, v in headers.items():
                cmd += ["-H", f"{k}: {v}"]
        if json_body is not None:
            if not has_content_type:
                cmd += ["-H", "Content-Type: application/json"]
            cmd += ["-d", json.dumps(json_body)]
        elif data is not None:
            cmd += ["-d", urllib.parse.urlencode(data)
                    if isinstance(data, dict) else str(data)]
        result = subprocess.run(cmd, capture_output=True, text=True)
        if result.returncode != 0:
            # Build a redacted version of the command for diagnostics — mask any
            # value that follows a header or -d flag containing 'secret' or
            # 'Authorization' so credentials are not leaked into logs.
            safe_cmd = []
            skip_next = False
            for i, part in enumerate(cmd):
                if skip_next:
                    safe_cmd.append('<redacted>')
                    skip_next = False
                elif part in ('-H', '-d') and i + 1 < len(cmd):
                    safe_cmd.append(part)
                    nxt = cmd[i + 1]
                    if any(kw in nxt.lower() for kw in ('secret', 'authorization', 'password')):
                        skip_next = True
                    # else: value will be appended normally in next iteration
                else:
                    safe_cmd.append(part)
            raise RuntimeError(
                f"curl {method} {url} failed (exit {result.returncode})\n"
                f"  cmd:    {' '.join(safe_cmd)}\n"
                f"  stderr: {result.stderr.strip() or '(empty)'}\n"
                f"  stdout: {result.stdout.strip() or '(empty)'}"
            )
        *body_lines, status_line = result.stdout.strip().splitlines()
        if _DEBUG:
            # With -D -, stdout is: <response headers>\r\n\r\n<body>\n<status_code>
            # Split at the first blank line to separate headers from body+status.
            raw = "\n".join(body_lines)
            if "\r\n\r\n" in raw:
                resp_headers_raw, body_part = raw.split("\r\n\r\n", 1)
            elif "\n\n" in raw:
                resp_headers_raw, body_part = raw.split("\n\n", 1)
            else:
                resp_headers_raw, body_part = "", raw
            print(f"  [debug] response headers for {method} {url}:")
            for hdr_line in resp_headers_raw.splitlines():
                print(f"  [debug]   {hdr_line.rstrip()}")
            body_lines = body_part.splitlines()
        return _CurlResponse(int(status_line), "\n".join(body_lines))

    def get(self, url, **kw):
        return self._request("GET", url, headers=kw.get("headers"),
                             params=kw.get("params"), verify=kw.get("verify"))

    def post(self, url, **kw):
        return self._request("POST", url, headers=kw.get("headers"),
                             data=kw.get("data"), json_body=kw.get("json"),
                             verify=kw.get("verify"))

    def put(self, url, **kw):
        return self._request("PUT", url, headers=kw.get("headers"),
                             data=kw.get("data"), json_body=kw.get("json"),
                             verify=kw.get("verify"))

    def patch(self, url, **kw):
        return self._request("PATCH", url, headers=kw.get("headers"),
                             data=kw.get("data"), json_body=kw.get("json"),
                             verify=kw.get("verify"))

    def delete(self, url, **kw):
        return self._request("DELETE", url, headers=kw.get("headers"),
                             params=kw.get("params"), verify=kw.get("verify"))


# Module-level session — mirrors the requests.post / requests.get module-level API
_session = _CurlSession()

# Keep get_verify_option for any callers that reference it directly, but it now
# only serves as the trigger for the _get_cacert_arg() print side-effect path.
def get_verify_option():
    custom_ca = os.environ.get('CUSTOM_CA_PATH')
    if custom_ca and os.path.exists(custom_ca):
        return custom_ca
    return True

# Constants
DMV_AGENT_NAME = "DMVIssuer"
BANK_AGENT_NAME = "BankVerifier"
HR_AGENT_NAME = "HRIssuer"

DMV_DOCUMENT_TYPE = "org.iso.18013.5.1.mDL"
HR_EMPLOYMENT_DOCUMENT_TYPE = "com.example.hr.portal.employment_v1"
HR_EMPLOYMENT_NAMESPACE = "com.example.hr.portal.1"

# Debug flag — set to True by --debug CLI argument
_DEBUG = False


def _debug_dump(method: str, url: str, body: Any, headers: dict = None) -> None:
    """Print a formatted request or response body when debug mode is active."""
    if _DEBUG:
        print(f"  [debug] {method} {url}")
        if headers:
            # Redact the token value but show the type so we can verify it is present
            for k, v in headers.items():
                if k.lower() == 'authorization':
                    parts = v.split(' ', 1)
                    redacted = f"{parts[0]} <{len(parts[1])} chars>" if len(parts) == 2 else '<redacted>'
                    print(f"  [debug] header {k}: {redacted}")
                else:
                    print(f"  [debug] header {k}: {v}")
        if body is not None:
            print(json.dumps(body, indent=2))

def _with_suffix(name: str, suffix: str) -> str:
    """Return 'name (suffix)' when suffix is non-empty, else name unchanged."""
    return f"{name} ({suffix})" if suffix else name

INSTRUCTIONS = """This script is used to create the .env file for the
demo environment when the verifiable credentials environment is running
in an onpremise environment.

There are a couple of environment variables which will need to be
customised for the envionment in use, mostly AGENCY_URL and OIDC_TOKEN_ENDPOINT.

If the verifiable credentials environment is running in an OpenShift cluster
the KUBERNETES=1 environment variable can be set to tell this script to
dynamically obtain the required information.
"""

def usage():
    """Display usage instructions and exit."""
    print("Instructions:")
    print("=============")
    print(INSTRUCTIONS)
    sys.exit(1)

def get_access_token(token_endpoint, client_id, client_secret):
    """
    Retrieve an access token.
    
    Args:
        token_endpoint: OAuth token endpoint URL
        client_id: OAuth client ID
        client_secret: OAuth client secret
        
    Returns:
        Access token string
    """
    data = {
        'client_id': client_id,
        'client_secret': client_secret,
        'grant_type': 'client_credentials'
    }
    
    headers = {
        'Accept': 'application/json',
        'Content-Type': 'application/x-www-form-urlencoded'
    }
    
    response = _session.post(token_endpoint, headers=headers, data=data, verify=get_verify_option())
    
    if response.status_code != 200:
        print(f"Error getting access token: {response.text}")
        return None
        
    return response.json().get('access_token')

def build_logo_data(app_host, public_logo_path, local_logo_file_path):
    """
    Build a logo payload referencing the hosted logo URL.

    The agency enforces a 500-character maxLength on logo.uri, which rules out
    base64-embedded data: URIs for anything but trivial images.  The wallet
    client (not the agency) fetches the logo at display time, so a URL
    reference works correctly for both local (http://) and production (https://)
    deployments.  The local_logo_file_path parameter is retained for signature
    compatibility but is no longer used.
    """
    if app_host:
        return {'uri': f"{app_host}{public_logo_path}"}

    return None

def build_display_entry(display_name, app_host, public_logo_path, local_logo_file_path,
                        background_color=None, text_color=None):
    """
    Create a display entry with an optional logo payload.
    """
    display_entry = {
        'locale': 'en-AU',
        'name': display_name
    }

    logo_data = build_logo_data(app_host, public_logo_path, local_logo_file_path)
    if logo_data:
        display_entry['logo'] = logo_data

    if background_color:
        display_entry['background_color'] = background_color

    if text_color:
        display_entry['text_color'] = text_color

    return display_entry

def create_agent(agency_url, access_token, agent_id, agent_name, is_did_on_ledger, agent_type,
                 saas_auth_provider=None, default_client_id=None):
    """
    Create an agent.
    
    Args:
        agency_url: Agency URL
        access_token: Access token for authentication
        agent_id: Agent ID (can be empty string for new agents)
        agent_name: Agent name
        is_did_on_ledger: Boolean indicating if DID is on ledger
        agent_type: Type of agent (issuer or verifier)
        saas_auth_provider: Default authorization provider ID for issuer profiles (on-prem only)
        default_client_id: Default client ID for issuer profiles (--saas-only only)
        
    Returns:
        Agent data as dictionary
    """
    print(f"Creating the agent: {agent_name}")
    
    headers = {
        'Accept': 'application/json',
        'Authorization': f'Bearer {access_token}'
    }
    
    headers['Content-Type'] = 'application/json'

    agent_data = {
        'id': agent_id,
        'name': agent_name,
        'is_did_on_ledger': is_did_on_ledger,
        'agent_type': agent_type,
        'did_method': 'did:web'
    }

    project_name = os.environ.get('PROJECT_NAME', 'local')

    if agent_type == "verifier":
        # For verifier, add profile with logo and 'verifier' attribute
        bank_host = os.environ.get('BANK_HOST', '')
        logo_file_path = "bank-app/public/logo.png"

        agent_data['profile'] = {
            'verifier': {
                'root_of_trust': {
                    'system_generated': {}
                },
                'metadata': {
                    'response_types': ['vp_token'],
                    'vp_formats_supported': {
                        'mso_mdoc': {
                            'issuerauth_alg_values': [-9, -7],
                            'deviceauth_alg_values': [-9, -7]
                        }
                    }
                },
                'default_exchange_template': {
                    'response_mode': 'direct_post',
                    'client_id_prefix': 'redirect_uri',
                    'request_mode': 'by_value_params',
                    'default_authorization_url_scheme': 'openid4vp://',
                    'ttl': 120
                }
            },
            'display': [
                build_display_entry(_with_suffix('Smart Money Bank', project_name), bank_host, '/logo.png', logo_file_path)
            ]
        }

    elif agent_type == "issuer":
        # For issuer, add profile with logo
        issuer_display_name = _with_suffix('Department of Motor Vehicles', project_name)
        issuer_host = os.environ.get('DMV_HOST', '')
        issuer_logo_path = '/logo.png'
        issuer_logo_file = 'dmv-app/public/logo.png'

        if agent_name.startswith(HR_AGENT_NAME):
            issuer_display_name = _with_suffix('HR Portal Credential Services', project_name)
            issuer_host = os.environ.get('HR_HOST', '')
            issuer_logo_path = '/logo.svg'
            issuer_logo_file = 'hr-portal/public/logo.svg'

        issuer_profile = {
            'root_of_trust': {
                'system_generated': {}
            }
        }
        if saas_auth_provider:
            issuer_profile['default_authorization_provider'] = saas_auth_provider
        if default_client_id:
            issuer_profile['default_client_id'] = default_client_id

        agent_data['profile'] = {
            'display': [
                build_display_entry(issuer_display_name, issuer_host, issuer_logo_path, issuer_logo_file)
            ],
            'issuer': issuer_profile,
        }

    post_url = f"{agency_url}/v1.0/diagency/agents?includepass=true"
    _debug_dump("POST request →", post_url, agent_data, headers=headers)
    response = _session.post(
        post_url,
        headers=headers,
        json=agent_data,
        verify=get_verify_option()
    )
    try:
        resp_body = response.json()
    except Exception:
        resp_body = response.text
    _debug_dump(f"POST response ← {response.status_code}", post_url, resp_body)

    if response.status_code not in [200, 201]:
        print(f"Error creating agent: {response.text}")
        return None

    return resp_body

def build_dmv_credential_configuration(agency_url, suffix=''):
    """
    Build the credential_configurations POST payload for the DMV Driver's License.

    Merges what was previously sent to credential_schemas and credential_definitions
    into a single dict ready for create_credential_configuration().

    Returns:
        dict with schema, definitions, and state keys
    """
    return {
        "template_id": DMV_DOCUMENT_TYPE,
        "display": [
            {
                "name": _with_suffix("Mobile Driver's License", suffix),
                "description": "An ISO/IEC 18013-5 compliant mobile driver's license (mDL).",
                "locale": "en"
            }
        ]
    }

def build_dmv_schema_overrides(app_host):
    """
    Build schema overrides for DMV credential display colors.
    
    Returns a dict with the display entry override containing brand colors.
    """
    return {
        "schema": {
            "$oid4vc": {
                "display": [
                    build_display_entry(
                        "Mobile Driver's License",
                        app_host,
                        '/logo.png',
                        'dmv-app/public/logo.png',
                        background_color='#BB162D',
                        text_color='#FFFFFF'
                    )
                ]
            }
        }
    }




def build_hr_credential_configuration(agency_url, suffix=''):
    """
    Build the credential_configurations POST payload for the HR Proof of Employment credential.

    Merges what was previously sent to credential_schemas and credential_definitions
    into a single dict ready for create_credential_configuration().

    Returns:
        dict with schema, definitions, and state keys
    """
    namespace_base_id = "https://example.org/schemas/hr/employment"
    namespace_id = f"{namespace_base_id}/{HR_EMPLOYMENT_NAMESPACE}"

    return {
        "display": [
            {
                "name": _with_suffix("Proof of Employment and Income", suffix),
                "description": "An ISO/IEC 18013-5 formatted Proof of Employment and Income.",
                "locale": "en"
            }
        ],
        "schema": {
            "name": "hr-employment-schema",
            "version": "1.0",
            "schema": {
                "$schema": "https://json-schema.org/draft/2020-12/schema",
                "$linkedData": {
                    "identifier": HR_EMPLOYMENT_DOCUMENT_TYPE,
                    "@id": namespace_base_id,
                    "@vocab": namespace_base_id,
                    "@type": HR_EMPLOYMENT_DOCUMENT_TYPE
                },
                "$oid4vc": {
                    "display": [
                        build_display_entry(
                            "Proof of Employment and Income",
                            os.environ.get('HR_HOST', ''),
                            '/logo.svg',
                            'hr-portal/public/logo.svg',
                            background_color='#9F6939',
                            text_color='#FFFFFF'
                        )
                    ]
                },
                "type": "object",
                "properties": {
                    HR_EMPLOYMENT_NAMESPACE: {
                        "$linkedData": {
                            "identifier": HR_EMPLOYMENT_NAMESPACE,
                            "@id": namespace_id
                        },
                        "type": "object",
                        "properties": {
                            "@context": {
                                "type": "array"
                            },
                            "employee_id": {
                                "$linkedData": {
                                    "identifier": "employee_id",
                                    "@id": f"{namespace_id}/employee_id"
                                },
                                "$oid4vc": {
                                    "display": [{"name": "Employee ID", "locale": "en"}]
                                },
                                "type": "string"
                            },
                            "document_number": {
                                "$linkedData": {
                                    "identifier": "document_number",
                                    "@id": f"{namespace_id}/document_number"
                                },
                                "$oid4vc": {
                                    "display": [{"name": "Document number", "locale": "en"}]
                                },
                                "type": "string"
                            },
                            "given_name": {
                                "$linkedData": {
                                    "identifier": "given_name",
                                    "@id": f"{namespace_id}/given_name"
                                },
                                "$oid4vc": {
                                    "display": [{"name": "Given name", "locale": "en"}]
                                },
                                "type": "string"
                            },
                            "family_name": {
                                "$linkedData": {
                                    "identifier": "family_name",
                                    "@id": f"{namespace_id}/family_name"
                                },
                                "$oid4vc": {
                                    "display": [{"name": "Family name", "locale": "en"}]
                                },
                                "type": "string"
                            },
                            "email": {
                                "$linkedData": {
                                    "identifier": "email",
                                    "@id": f"{namespace_id}/email"
                                },
                                "$oid4vc": {
                                    "display": [{"name": "Email", "locale": "en"}]
                                },
                                "type": "string"
                            },
                            "employer_name": {
                                "$linkedData": {
                                    "identifier": "employer_name",
                                    "@id": f"{namespace_id}/employer_name"
                                },
                                "$oid4vc": {
                                    "display": [{"name": "Employer name", "locale": "en"}]
                                },
                                "type": "string"
                            },
                            "employer_entity_id": {
                                "$linkedData": {
                                    "identifier": "employer_entity_id",
                                    "@id": f"{namespace_id}/employer_entity_id"
                                },
                                "$oid4vc": {
                                    "display": [{"name": "Employer entity ID", "locale": "en"}]
                                },
                                "type": "string"
                            },
                            "job_title": {
                                "$linkedData": {
                                    "identifier": "job_title",
                                    "@id": f"{namespace_id}/job_title"
                                },
                                "$oid4vc": {
                                    "display": [{"name": "Job title", "locale": "en"}]
                                },
                                "type": "string"
                            },
                            "department": {
                                "$linkedData": {
                                    "identifier": "department",
                                    "@id": f"{namespace_id}/department"
                                },
                                "$oid4vc": {
                                    "display": [{"name": "Department", "locale": "en"}]
                                },
                                "type": "string"
                            },
                            "employment_status": {
                                "$linkedData": {
                                    "identifier": "employment_status",
                                    "@id": f"{namespace_id}/employment_status"
                                },
                                "$oid4vc": {
                                    "display": [{"name": "Employment status", "locale": "en"}]
                                },
                                "type": "string"
                            },
                            "employment_type": {
                                "$linkedData": {
                                    "identifier": "employment_type",
                                    "@id": f"{namespace_id}/employment_type"
                                },
                                "$oid4vc": {
                                    "display": [{"name": "Employment type", "locale": "en"}]
                                },
                                "type": "string"
                            },
                            "start_date": {
                                "$linkedData": {
                                    "identifier": "start_date",
                                    "@id": f"{namespace_id}/start_date"
                                },
                                "$oid4vc": {
                                    "display": [{"name": "Start date", "locale": "en"}]
                                },
                                "type": "string",
                                "format": "date"
                            },
                            "annual_income": {
                                "$linkedData": {
                                    "identifier": "annual_income",
                                    "@id": f"{namespace_id}/annual_income"
                                },
                                "$oid4vc": {
                                    "display": [{"name": "Annual income", "locale": "en"}]
                                },
                                "type": "string"
                            },
                            "pay_frequency": {
                                "$linkedData": {
                                    "identifier": "pay_frequency",
                                    "@id": f"{namespace_id}/pay_frequency"
                                },
                                "$oid4vc": {
                                    "display": [{"name": "Pay frequency", "locale": "en"}]
                                },
                                "type": "string"
                            },
                            "work_location": {
                                "$linkedData": {
                                    "identifier": "work_location",
                                    "@id": f"{namespace_id}/work_location"
                                },
                                "$oid4vc": {
                                    "display": [{"name": "Work location", "locale": "en"}]
                                },
                                "type": "string"
                            },
                            "manager_name": {
                                "$linkedData": {
                                    "identifier": "manager_name",
                                    "@id": f"{namespace_id}/manager_name"
                                },
                                "$oid4vc": {
                                    "display": [{"name": "Manager", "locale": "en"}]
                                },
                                "type": "string"
                            },
                            "issuing_authority": {
                                "$linkedData": {
                                    "identifier": "issuing_authority",
                                    "@id": f"{namespace_id}/issuing_authority"
                                },
                                "$oid4vc": {
                                    "display": [{"name": "Issuing authority", "locale": "en"}]
                                },
                                "type": "string"
                            }
                        },
                        "required": [
                            "employee_id",
                            "document_number",
                            "given_name",
                            "family_name",
                            "employer_name",
                            "job_title",
                            "employment_status",
                            "start_date",
                            "issuing_authority"
                        ],
                        "additionalProperties": False
                    }
                },
                "required": [HR_EMPLOYMENT_NAMESPACE],
                "additionalProperties": False
            }
        },
        "definitions": [
            {
                "credential_document_type": [HR_EMPLOYMENT_DOCUMENT_TYPE],
                "credential_format": "mso_mdoc",
                "credential_signing_algorithm": "ESP256",
                "cryptographic_binding_methods": ["cose_key"],
                "key_proof_types": {
                    "jwt": ["ES256"]
                }
            }
        ],
        "state": "draft"
    }


def _deep_update(target: dict, updates: dict) -> None:
    """
    Recursively update target dict with updates dict, preserving nested structures.
    """
    for key, value in updates.items():
        if isinstance(value, dict) and isinstance(target.get(key), dict):
            _deep_update(target[key], value)
        else:
            target[key] = value




def create_credential_configuration(agency_url, access_token, config_data, definition_overrides=None, schema_overrides=None):
    """
    Create a credential configuration using the new credential_configurations API.

    Posts config_data with state "draft", then publishes it via PUT.

    Args:
        agency_url: Agency URL
        access_token: Access token for authentication
        config_data: Full configuration payload (schema, definitions, state)
        definition_overrides: Optional dict of overrides to merge into definitions[0]
                              before the PUT (e.g. {"key_proof_types": {"jwt": ["ES256"]}})
        schema_overrides: Optional dict of overrides to merge into schema before the PUT
                         (e.g. {"schema": {"$oid4vc": {"display": [...]}}})

    Returns:
        Tuple of (credential_definition_id, schema_id), or (None, None) on failure
    """
    headers = {
        'Content-Type': 'application/json',
        'Accept': 'application/json',
        'Authorization': f'Bearer {access_token}'
    }

    post_url = f"{agency_url}/v1.0/diagency/credential_configurations"

    # Step 1 — create in draft state
    _debug_dump("POST request →", post_url, config_data)
    response = _session.post(
        post_url,
        headers=headers,
        json=config_data,
        verify=get_verify_option()
    )

    try:
        post_body = response.json()
    except ValueError:
        post_body = response.text
    _debug_dump(f"POST response ← {response.status_code}", post_url, post_body)

    if response.status_code not in [200, 201]:
        print(f"Error creating credential configuration (POST): {response.text}")
        return None, None

    configuration_id = post_body.get('id') if isinstance(post_body, dict) else None
    if not configuration_id:
        print("Error creating credential configuration: no id in POST response")
        return None, None

    # Step 2 — publish: start from the POST response body, strip server-assigned
    # fields that must not be echoed back, then set state to "published"
    put_url = f"{agency_url}/v1.0/diagency/credential_configurations/{configuration_id}"
    put_payload = {k: v for k, v in post_body.items() if k not in ("id", "owner_id", "template_id")}
    put_payload["state"] = "published"

    # Apply any definition-level overrides to definitions[0] before publishing
    if definition_overrides and isinstance(put_payload.get("definitions"), list) and put_payload["definitions"]:
        put_payload["definitions"][0].update(definition_overrides)
    
    # Apply any schema-level overrides before publishing
    if schema_overrides and isinstance(put_payload.get("schema"), dict):
        _deep_update(put_payload["schema"], schema_overrides)
    _debug_dump("PUT request →", put_url, put_payload)
    put_response = _session.put(
        put_url,
        headers=headers,
        json=put_payload,
        verify=get_verify_option()
    )

    try:
        put_body = put_response.json()
    except ValueError:
        put_body = put_response.text
    _debug_dump(f"PUT response ← {put_response.status_code}", put_url, put_body)

    if put_response.status_code not in [200, 201]:
        print(f"Error publishing credential configuration (PUT): {put_response.text}")
        return None, None

    if not isinstance(put_body, dict):
        print("Error publishing credential configuration: unexpected non-JSON PUT response")
        return None, None

    created_definition_ids = put_body.get('created_definition_ids', [])
    if not created_definition_ids:
        print("Error publishing credential configuration: no created_definition_ids in PUT response")
        return None, None

    schema_id = put_body.get('created_schema_id')
    return created_definition_ids[0], schema_id


def create_oid4vp_exchange_template(agency_url, access_token, suffix=''):
    """
    Create exchange template.
    
    Args:
        agency_url: Agency URL
        access_token: Access token for authentication
        suffix: Optional suffix to append to the template name
        
    Returns:
        Template ID
    """
    headers = {
        'Content-Type': 'application/json',
        'Accept': 'application/json',
        'Authorization': f'Bearer {access_token}'
    }
    
    template_data = {
        "name": _with_suffix("Identity Verification", suffix),
        "description": "Request for identity verification using mobile drivers license",
        "exchange_template": {
            "client_id_prefix": "x509_hash",
            "request_mode": "by_reference_jwt",
            "response_mode": "direct_post.jwt",
            "dcql_query": {
                "credentials": [
                    {
                        "id": "mobile_id",
                        "format": "mso_mdoc",
                        "meta": {
                            "doctype_value": "org.iso.18013.5.1.mDL"
                        },
                        "claims": [
                            {
                                "path": ["org.iso.18013.5.1", "family_name"]
                            },
                            {
                                "path": ["org.iso.18013.5.1", "given_name"]
                            },
                            {
                                "path": ["org.iso.18013.5.1", "birth_date"]
                            },
                            {
                                "path": ["org.iso.18013.5.1", "resident_address"]
                            },
                            {
                                "path": ["org.iso.18013.5.1", "resident_city"]
                            },
                            {
                                "path": ["org.iso.18013.5.1", "resident_state"]
                            },
                            {
                                "path": ["org.iso.18013.5.1", "resident_postal_code"]
                            },
                            {
                                "path": ["org.iso.18013.5.1", "resident_country"]
                            }
                        ]
                    }
                ]
            }
        }
    }
    
    response = _session.post(
        f"{agency_url}/v1.0/oidvc/vp/exchange_templates",
        headers=headers,
        json=template_data,
        verify=get_verify_option()
    )
    
    if response.status_code not in [200, 201]:
        print(f"Error creating exchange template: {response.text}")
        return None
        
    return response.json().get('id')

def create_hr_oid4vp_exchange_template(agency_url, access_token, suffix=''):
    """
    Create HR employment verification exchange template.
    
    Args:
        agency_url: Agency URL
        access_token: Access token for authentication
        suffix: Optional suffix to append to the template name
        
    Returns:
        Template ID
    """
    headers = {
        'Content-Type': 'application/json',
        'Accept': 'application/json',
        'Authorization': f'Bearer {access_token}'
    }
    
    template_data = {
        "name": _with_suffix("HR Employment Verification", suffix),
        "description": "Request first name, surname and salary from proof of employment credential",
        "exchange_template": {
            "client_id_prefix": "x509_hash",
            "request_mode": "by_reference_jwt",
            "response_mode": "direct_post.jwt",
            "dcql_query": {
                "credentials": [
                    {
                        "id": "employment_credential",
                        "format": "mso_mdoc",
                        "meta": {
                            "doctype_value": HR_EMPLOYMENT_DOCUMENT_TYPE
                        },
                        "claims": [
                            {
                                "path": [HR_EMPLOYMENT_NAMESPACE, "given_name"]
                            },
                            {
                                "path": [HR_EMPLOYMENT_NAMESPACE, "family_name"]
                            },
                            {
                                "path": [HR_EMPLOYMENT_NAMESPACE, "annual_income"]
                            }
                        ]
                    }
                ]
            }
        }
    }
    
    response = _session.post(
        f"{agency_url}/v1.0/oidvc/vp/exchange_templates",
        headers=headers,
        json=template_data,
        verify=get_verify_option()
    )
    
    if response.status_code not in [200, 201]:
        print(f"Error creating HR exchange template: {response.text}")
        return None
        
    return response.json().get('id')

def create_isvdc_issuer_vical_url(vicalBaseUrl, issuer_agent_id) -> str:
    """
    Create ISVDC issuer VICAL URL.
    """

    return f'{vicalBaseUrl}/v1.0/diagency/trust/anchor/{issuer_agent_id}/vical'


def create_trusted_authority(agency_url, access_token, vicalUrl, suffix='', issuer_label='') -> None:
    """
    Create trusted authority.

    Args:
        agency_url:    Agency URL
        access_token:  Access token for authentication
        vicalUrl:      VICAL URL containing the issuer trust anchor cert
        suffix:        Optional deployment suffix appended to the registry name
        issuer_label:  Short issuer identifier included in the registry name
                       (e.g. 'DMV organisations', 'HR organisations')
    """
    headers = {
        'Content-Type': 'application/json',
        'Accept': 'application/json',
        'Authorization': f'Bearer {access_token}'
    }

    if issuer_label:
        base_name = f"Association of {issuer_label} VICAL"
    else:
        base_name = "Demo Vical"

    reg_payload = {
        "name": _with_suffix(base_name, suffix),
        "activated": True,
        "endpoint": vicalUrl,
        "registryType": "vical",
        "entityType": "issuer"
    }

    # Create a reference to a remote registry
    dc_remote_reg_url = f"{agency_url}/v1.0/diagency/trust/remote_providers/registries"
    response = _session.post(
        url=dc_remote_reg_url,
        headers=headers,
        json=reg_payload,
        verify=get_verify_option()
    )

    if response.status_code not in [200, 201]:
        print(f"Error creating trust registry: {response.text}")
        return None

    reg_create_resp = response.json()
    print(f"Successfully created trust registry: {reg_create_resp}")

    # Trigger the dc-agency to proactively pull and cache the VICAL data.
    # Use Accept-only headers — no Content-Type, since there is no request body.
    # Sending Content-Type: application/json with an empty body triggers a 400
    # from Akamai's WAF.
    # NOTE: On ISV SaaS deployments the dc-agency makes this outbound call to its
    # own public Akamai-fronted hostname, which Akamai also blocks as a
    # self-referential request.  The registry is still registered; the fetch
    # failure is logged as a warning.
    fetch_headers = {
        'Authorization': headers['Authorization'],
        # 'Content-Length': 0
    }
    dc_remote_reg_fetch_url = f"{dc_remote_reg_url}/{reg_create_resp.get('id')}/fetch"
    print(f"Fetching VICAL data from {dc_remote_reg_fetch_url}")
    response = _session.post(
        url=dc_remote_reg_fetch_url,
        headers=fetch_headers,
        json={},
        verify=get_verify_option()
    )

    if response.status_code not in [200, 201]:
        print(f"Warning: could not pre-fetch VICAL data ({response.status_code}): "
              f"{response.text[:200]}")
    else:
        reg_resp = response.json()
        print(f"Successfully fetched registry data: {reg_resp}")

    # Return the registry dict from the create step so callers can log the id.
    return reg_create_resp

def configure_bank_aki_trust(agency_url, access_token, bank_agent_id, registry_ids) -> bool:

    headers = {
        'Content-Type': 'application/json',
        'Accept': 'application/json',
        'Authorization': f"Bearer {access_token}"
    }

    agent_url = f"{agency_url}/v1.0/diagency/agents/{bank_agent_id}"

    # Read the current agent profile
    get_resp = _session.get(agent_url, headers=headers, verify=get_verify_option())
    if get_resp.status_code != 200:
        print(f"Error reading bank agent profile: {get_resp.text}")
        return False

    profile = get_resp.json().get('profile', {})

    # Navigate to trust_registries_to_use, creating intermediate dicts if absent
    trust_cfg = (
        profile
        .setdefault('verifier', {})
        .setdefault('default_exchange_template', {})
        .setdefault('trust_registries_to_use', {})
    )
    trust_cfg['trusted_authority_types'] = ['aki']
    trust_cfg['issuer_registries'] = registry_ids

    # Write the patched profile back
    put_resp = _session.put(
        agent_url,
        headers=headers,
        json={'profile': profile},
        verify=get_verify_option()
    )
    if put_resp.status_code not in [200, 201]:
        print(f"Error updating bank agent profile for AKI trust: {put_resp.text}")
        return False

    print(f"Configured AKI trust on bank agent {bank_agent_id} with registries: {registry_ids}")
    return True




def _ensure_saas_introspection_provider(agency_url: str, admin_access_token: str,
                                         saas_base_url: str,
                                         known_providers: set) -> str:
    """
    Ensure a 'local' (JWKS-based) auth introspection provider exists on the
    dc-agency for the given SaaS tenant.

    Idempotent: if a provider derived from this tenant's hostname already exists
    (either from a previous API call in this run, tracked via known_providers, or
    already present on the server) it is reused without a second POST.

    Returns the provider name so the caller can set it on an agent profile.
    """
    tenant_host = urllib.parse.urlparse(saas_base_url).hostname or saas_base_url
    provider_name = f"isv-saas-{tenant_host}"

    if provider_name in known_providers:
        return provider_name

    headers = {
        'Accept': 'application/json',
        'Content-Type': 'application/json',
        'Authorization': f'Bearer {admin_access_token}',
    }
    providers_url = f"{agency_url}/v1.0/diagency/auth_introspection_config/providers"

    # Check whether this provider already exists on the server.
    # If it does, verify the jwks_sub_path is correct; if it was registered with
    # the wrong path (e.g. '/publickeys' from an earlier deployment), delete it
    # so it gets recreated below with the correct '/jwks' path.
    list_resp = _session.get(providers_url, headers=headers, verify=get_verify_option())
    if list_resp.status_code == 200:
        try:
            body = list_resp.json()
            existing = body if isinstance(body, list) else body.get("providers", [])
            for p in existing:
                if p.get("name") == provider_name:
                    stored_path = (p.get("local") or {}).get("jwks_sub_path", "")
                    if stored_path == "/jwks":
                        print(f"Auth introspection provider '{provider_name}' already exists — reusing.")
                        known_providers.add(provider_name)
                        return provider_name
                    # Stale provider with wrong JWKS path — delete so we recreate it.
                    provider_id = p.get("id", "")
                    print(f"Auth introspection provider '{provider_name}' has stale "
                          f"jwks_sub_path '{stored_path}' — deleting and recreating.")
                    del_url = f"{providers_url}/{provider_id}"
                    _session.delete(del_url, headers=headers, verify=get_verify_option())
                    break
        except Exception:
            pass

    provider_payload = {
        "name": provider_name,
        "endpoint": f"{saas_base_url}/oauth2",
        "type": "local",
        "local": {
            "jwks_sub_path": "/jwks",
        },
        "oid4vci": {},
        "claims": [
            {"name": "iss", "value": f"{saas_base_url}/oauth2"},
        ],
        "activated": True,
    }
    _debug_dump("POST auth introspection provider →", providers_url, provider_payload, headers=headers)
    create_resp = _session.post(providers_url, headers=headers, json=provider_payload,
                                verify=get_verify_option())
    try:
        create_body = create_resp.json()
    except Exception:
        create_body = create_resp.text
    _debug_dump(f"POST auth introspection provider ← {create_resp.status_code}",
                providers_url, create_body)
    if create_resp.status_code not in (200, 201):
        raise RuntimeError(
            f"Failed to create auth introspection provider '{provider_name}' "
            f"({create_resp.status_code}): {create_resp.text}"
        )
    print(f"Created auth introspection provider '{provider_name}'.")
    known_providers.add(provider_name)
    return provider_name


def main():
    """Main function to execute the script."""
    global _DEBUG
    _DEBUG = '--debug' in sys.argv

    # Get agency URLs from environment variables (required)
    agency_url = os.environ.get('AGENCY_URL')
    vical_base_url = os.environ.get('VICAL_BASE_URL')
    oidc_token_endpoint = os.environ.get('OIDC_TOKEN_ENDPOINT')
    dmv_extra_redirect_uris = []
    
    if not agency_url or not oidc_token_endpoint:
        print("Error: AGENCY_URL and OIDC_TOKEN_ENDPOINT environment variables must be provided.")
        sys.exit(1)

    token_endpoint_host = urllib.parse.urlparse(oidc_token_endpoint).hostname
    if token_endpoint_host and token_endpoint_host not in ('localhost', '127.0.0.1', 'iviadcgw'):
        dmv_extra_redirect_uris.append(f"https://{token_endpoint_host}/pkmsoidc")
        
    admin_name = os.environ.get('ADMIN_NAME', '00000000-0000-4000-8000-000000000000')
    admin_password = os.environ.get('ADMIN_PASSWORD', 'secret')
    
    # Get tenant admin access token
    print("Getting an access token...")
    admin_access_token = get_access_token(oidc_token_endpoint, admin_name, admin_password)
    
    if not admin_access_token:
        print("Error> failed to obtain an access token.")
        sys.exit(1)
    
    project_name = os.environ.get('PROJECT_NAME', 'local')
    dmv_agent_name = f"{DMV_AGENT_NAME}_{project_name}"
    bank_agent_name = f"{BANK_AGENT_NAME}_{project_name}"
    hr_agent_name = f"{HR_AGENT_NAME}_{project_name}"

    # Read Verify tenant URLs early — needed to register auth introspection
    # providers before agent creation.  Full bootstrap credential validation
    # happens later in the provisioning block.
    _dmv_verify_base_url_early = os.environ.get('DMV_IBM_VERIFY_BASE_URL', '')
    _hr_verify_base_url_early  = os.environ.get('HR_IBM_VERIFY_BASE_URL', '')

    # For on-prem deployments (local or OpenShift without --saas-only), register
    # the SaaS auth introspection providers now so we can embed them in each
    # issuer agent at creation time.  In --saas-only mode the SaaS-hosted
    # dc-agency manages its own provider configuration so we leave these as None.
    # The SAAS_ONLY env var is set explicitly by the deploy scripts; it is NOT
    # derived from the agency URL because on OpenShift the URL is a real hostname
    # (not localhost) even when running our own dc-agency.
    _is_onprem_local = (os.environ.get('SAAS_ONLY', 'false').lower() != 'true')
    _known_providers: set = set()
    _dmv_auth_provider = None
    _hr_auth_provider  = None
    if _is_onprem_local:
        if not _dmv_verify_base_url_early or not _hr_verify_base_url_early:
            print("Error> DMV_IBM_VERIFY_BASE_URL and HR_IBM_VERIFY_BASE_URL must be set "
                  "for on-prem local deployments.")
            sys.exit(1)
        print("Registering SaaS auth introspection providers on local dc-agency...")
        try:
            _dmv_auth_provider = _ensure_saas_introspection_provider(
                agency_url, admin_access_token, _dmv_verify_base_url_early, _known_providers
            )
            _hr_auth_provider = _ensure_saas_introspection_provider(
                agency_url, admin_access_token, _hr_verify_base_url_early, _known_providers
            )
        except RuntimeError as exc:
            print(f"Error> failed to register SaaS auth introspection provider: {exc}")
            sys.exit(1)

    # Only --saas-only deployments set a default client ID on issuer profiles.
    # Reuse the wallet client ID pinned in verify_setup (the same value later
    # written to OID4VCI_WALLET_CLIENT_ID in the app .env files).
    import verify_setup as vs
    _issuer_default_client_id = None if _is_onprem_local else vs._WALLET_CLIENT_ID

    # Create DMV issuer agent
    dmv_agent = create_agent(agency_url, admin_access_token, "", dmv_agent_name, False, "issuer",
                             saas_auth_provider=_dmv_auth_provider,
                             default_client_id=_issuer_default_client_id)
    if dmv_agent is None:
        print("Error> failed to create DMV agent.")
        sys.exit(1)

    dmv_agent_id = dmv_agent.get('id')
    dmv_agent_client_id = dmv_agent.get('client_id') or dmv_agent_id
    dmv_agent_password = dmv_agent.get('client_secret')
    dmv_agent_did = dmv_agent.get('did')
    # dmv_agent_iaca_root_cert = dmv_agent.get('profile', {}).get('issuer', {}).get('root_of_trust', {}).get('x5c', {}).get('certificate')

    # Create HR issuer agent
    hr_agent = create_agent(agency_url, admin_access_token, "", hr_agent_name, False, "issuer",
                            saas_auth_provider=_hr_auth_provider,
                            default_client_id=_issuer_default_client_id)
    if hr_agent is None:
        print("Error> failed to create HR agent.")
        sys.exit(1)

    hr_agent_id = hr_agent.get('id')
    hr_agent_client_id = hr_agent.get('client_id') or hr_agent_id
    hr_agent_password = hr_agent.get('client_secret')
    hr_agent_did = hr_agent.get('did')
    
    # Create Bank agent
    bank_agent = create_agent(agency_url, admin_access_token, "", bank_agent_name, False, "verifier")
    if bank_agent is None:
        print("Error> failed to create Bank agent.")
        sys.exit(1)
        
    bank_agent_id = bank_agent.get('id')
    bank_agent_client_id = bank_agent.get('client_id') or bank_agent_id
    bank_agent_password = bank_agent.get('client_secret')
    
    # Generate a DMV access token
    print("Generating DMV access token...")
    dmv_access_token = get_access_token(oidc_token_endpoint, dmv_agent_client_id, dmv_agent_password)
    if not dmv_access_token:
        print("Error> failed to obtain DMV access token.")
        sys.exit(1)

    # Generate an HR access token
    print("Generating HR access token...")
    hr_access_token = get_access_token(oidc_token_endpoint, hr_agent_client_id, hr_agent_password)
    if not hr_access_token:
        print("Error> failed to obtain HR access token.")
        sys.exit(1)
    
    # Generate a banking access token
    print("Generating Bank access token...")
    bank_access_token = get_access_token(oidc_token_endpoint, bank_agent_client_id, bank_agent_password)
    if not bank_access_token:
        print("Error> failed to obtain Bank access token.")
        sys.exit(1)
    
    # Create DMV credential configuration
    print("Creating DMV credential configuration...")
    credential_definition_id, schema_id = create_credential_configuration(
        agency_url,
        dmv_access_token,
        build_dmv_credential_configuration(agency_url, suffix=project_name),
        definition_overrides={"key_proof_types": {"jwt": ["ES256"]}},
        schema_overrides=build_dmv_schema_overrides(os.environ.get('DMV_HOST', ''))
    )
    if not credential_definition_id:
        print("Error> failed to create DMV credential configuration.")
        sys.exit(1)
    print(f"Created DMV credential configuration with definition ID: {credential_definition_id}, schema ID: {schema_id}")

    # Create HR credential configuration
    print("Creating HR credential configuration...")
    hr_credential_definition_id, hr_schema_id = create_credential_configuration(
        agency_url,
        hr_access_token,
        build_hr_credential_configuration(agency_url, suffix=project_name)
    )
    if not hr_credential_definition_id:
        print("Error> failed to create HR credential configuration.")
        sys.exit(1)
    print(f"Created HR credential configuration with definition ID: {hr_credential_definition_id}, schema ID: {hr_schema_id}")
    
    # Create exchange template
    print("Creating exchange template...")
    template_id = create_oid4vp_exchange_template(agency_url, bank_access_token, suffix=project_name)
    if not template_id:
        print("Error> failed to create exchange template.")
        sys.exit(1)
    print(f"Created exchange template with ID: {template_id}")

    # Create HR exchange template
    print("Creating HR exchange template...")
    hr_template_id = create_hr_oid4vp_exchange_template(agency_url, bank_access_token, suffix=project_name)
    if not hr_template_id:
        print("Error> failed to create HR exchange template.")
        sys.exit(1)
    print(f"Created HR exchange template with ID: {hr_template_id}")

    # Add issuers to the verifiers trusted authorities list
    print("Adding DMV issuer to the verifiers trusted authorities...")
    dmv_issuer_vical_url: str = create_isvdc_issuer_vical_url(vical_base_url, dmv_agent_id)
    dmv_issuing_authority = create_trusted_authority(agency_url, admin_access_token, dmv_issuer_vical_url, suffix=project_name, issuer_label='DMV organisations')
    dmv_issuing_authority_id = dmv_issuing_authority.get('id') if dmv_issuing_authority else None
    print(f"Created trusted DMV issuing authority with ID: {dmv_issuing_authority_id}")

    print("Adding HR issuer to the verifiers trusted authorities...")
    hr_issuer_vical_url: str = create_isvdc_issuer_vical_url(vical_base_url, hr_agent_id)
    hr_issuing_authority = create_trusted_authority(agency_url, admin_access_token, hr_issuer_vical_url, suffix=project_name, issuer_label='HR organisations')
    hr_issuing_authority_id = hr_issuing_authority.get('id') if hr_issuing_authority else None
    print(f"Created trusted HR issuing authority with ID: {hr_issuing_authority_id}")

    # Configure AKI-based trusted issuer validation on the bank verifier
    registry_ids = [r for r in [dmv_issuing_authority_id, hr_issuing_authority_id] if r]
    if registry_ids:
        print("Configuring bank verifier for AKI-based trusted issuer validation...")
        if not configure_bank_aki_trust(agency_url, admin_access_token, bank_agent_id, registry_ids):
            print("Warning - failed to configure AKI trust on bank agent. Continuing without AKI validation.")
    else:
        print("Warning - no trust registry IDs available, skipping AKI configuration")
    
    # Get application URLs from environment variables (required)
    dmv_app_url = os.environ.get('DMV_HOST')
    bank_app_url = os.environ.get('BANK_HOST')
    hr_app_url = os.environ.get('HR_HOST')

    is_app_prod_deploy: bool = os.environ.get('IS_APP_PROD_DEPLOY') == 'true'
    # All deployments (local and OpenShift) serve over HTTPS, so NODE_ENV must
    # always be 'production'.  The express-session cookie is configured as
    # secure=true only when NODE_ENV !== 'development', and a non-secure cookie
    # over an HTTPS connection breaks the login flow entirely.
    node_env_value: str = 'production'

    missing_vars = []
    if not dmv_app_url:
        missing_vars.append("DMV_HOST")
    if not bank_app_url:
        missing_vars.append("BANK_HOST")
    if not hr_app_url:
        missing_vars.append("HR_HOST")
    if missing_vars:
        print(f"Error: The following required environment variables are missing: {', '.join(missing_vars)}")
        sys.exit(1)

    # ── IBM Verify bootstrap credentials ──────────────────────────────────────
    dmv_verify_base_url       = os.environ.get('DMV_IBM_VERIFY_BASE_URL', '')
    dmv_bootstrap_client_id   = os.environ.get('DMV_IBM_VERIFY_BOOTSTRAP_CLIENT_ID', '')
    dmv_bootstrap_client_secret = os.environ.get('DMV_IBM_VERIFY_BOOTSTRAP_CLIENT_SECRET', '')

    hr_verify_base_url        = os.environ.get('HR_IBM_VERIFY_BASE_URL', '')
    hr_bootstrap_client_id    = os.environ.get('HR_IBM_VERIFY_BOOTSTRAP_CLIENT_ID', '')
    hr_bootstrap_client_secret = os.environ.get('HR_IBM_VERIFY_BOOTSTRAP_CLIENT_SECRET', '')

    bank_verify_base_url      = os.environ.get('BANK_IBM_VERIFY_BASE_URL', '')
    bank_bootstrap_client_id  = os.environ.get('BANK_IBM_VERIFY_BOOTSTRAP_CLIENT_ID', '')
    bank_bootstrap_client_secret = os.environ.get('BANK_IBM_VERIFY_BOOTSTRAP_CLIENT_SECRET', '')

    missing_bootstrap = []
    if not dmv_verify_base_url:    missing_bootstrap.append("DMV_IBM_VERIFY_BASE_URL")
    if not dmv_bootstrap_client_id: missing_bootstrap.append("DMV_IBM_VERIFY_BOOTSTRAP_CLIENT_ID")
    if not dmv_bootstrap_client_secret: missing_bootstrap.append("DMV_IBM_VERIFY_BOOTSTRAP_CLIENT_SECRET")
    if not hr_verify_base_url:     missing_bootstrap.append("HR_IBM_VERIFY_BASE_URL")
    if not hr_bootstrap_client_id: missing_bootstrap.append("HR_IBM_VERIFY_BOOTSTRAP_CLIENT_ID")
    if not hr_bootstrap_client_secret: missing_bootstrap.append("HR_IBM_VERIFY_BOOTSTRAP_CLIENT_SECRET")
    if not bank_verify_base_url:   missing_bootstrap.append("BANK_IBM_VERIFY_BASE_URL")
    if not bank_bootstrap_client_id: missing_bootstrap.append("BANK_IBM_VERIFY_BOOTSTRAP_CLIENT_ID")
    if not bank_bootstrap_client_secret: missing_bootstrap.append("BANK_IBM_VERIFY_BOOTSTRAP_CLIENT_SECRET")
    if missing_bootstrap:
        print(f"Error: Missing IBM Verify bootstrap vars: {', '.join(missing_bootstrap)}")
        sys.exit(1)

    # ── Provision IBM Verify objects for all three apps ───────────────────────
    app_name_label = project_name or "local"
    verify_creds_file = os.environ.get('VERIFY_CREDS_FILE', '')

    # Determine FIDO2 rpId/origin per deployment type.
    # For local deployments the HOST env vars are https://localhost:<port>;
    # for OpenShift they are https://<hostname>.
    def _rp_info(app_url: str) -> tuple:
        """Return (rp_hostname, rp_origin) for a given app URL."""
        parsed = urllib.parse.urlparse(app_url)
        hostname = parsed.hostname  # no port
        origin = f"{parsed.scheme}://{parsed.hostname}"
        if parsed.port and not (parsed.scheme == "https" and parsed.port == 443):
            origin += f":{parsed.port}"
        return hostname, origin

    dmv_rp_hostname, dmv_rp_origin = _rp_info(dmv_app_url)
    bank_rp_hostname, bank_rp_origin = _rp_info(bank_app_url)
    hr_rp_hostname, hr_rp_origin = _rp_info(hr_app_url)

    # Detect whether this is a local deployment (all three apps on localhost).
    # For local deployments we create a single unified FIDO2 RP per tenant rather
    # than one RP per app.  This keeps the Verify tenant tidy and avoids the
    # three-separate-RPs model that only makes sense for production hostnames.
    _is_local = (
        not is_app_prod_deploy
        and dmv_rp_hostname == "localhost"
        and hr_rp_hostname  == "localhost"
        and bank_rp_hostname == "localhost"
    )

    bank_group_name = f"Bank Users ({app_name_label})"

    if verify_creds_file and os.path.exists(verify_creds_file):
        print(f"Loading pre-provisioned IBM Verify credentials from {verify_creds_file}...")
        with open(verify_creds_file, 'r') as f:
            verify_creds = json.load(f)
        dmv_creds = verify_creds['dmv']
        hr_creds = verify_creds['hr']
        bank_creds = verify_creds['bank']
        # Provision (or locate) the per-project wallet app even in the pre-provisioned path.
        print("Ensuring OID4VCI wallet application exists in IBM Verify...")
        try:
            _dmv_wallet_token = vs.get_access_token(
                dmv_verify_base_url, dmv_bootstrap_client_id, dmv_bootstrap_client_secret
            )
            oid4vci_wallet_client_id = vs.provision_wallet_app(dmv_verify_base_url, _dmv_wallet_token)
        except RuntimeError as exc:
            print(f"Error: IBM Verify wallet app provisioning failed: {exc}")
            sys.exit(1)
    else:
        print("Provisioning IBM Verify objects (teardown then provision)...")
        try:
            vs.teardown_app_suite({"tenant": dmv_verify_base_url, "bootstrap_id": dmv_bootstrap_client_id,
                                   "bootstrap_secret": dmv_bootstrap_client_secret, "app_label": "DMV",
                                   "project_name": app_name_label, "is_bank": False})
            vs.teardown_app_suite({"tenant": hr_verify_base_url, "bootstrap_id": hr_bootstrap_client_id,
                                   "bootstrap_secret": hr_bootstrap_client_secret, "app_label": "HR Portal",
                                   "project_name": app_name_label, "is_bank": False})
            vs.teardown_app_suite({"tenant": bank_verify_base_url, "bootstrap_id": bank_bootstrap_client_id,
                                   "bootstrap_secret": bank_bootstrap_client_secret, "app_label": "Bank",
                                   "project_name": app_name_label, "is_bank": True, "bank_group_name": bank_group_name})

            _unified_dmv_rp_uuid: str = ""
            _unified_bank_rp_uuid: str = ""

            if _is_local:
                # ── Local deployment: unified FIDO2 RPs ──────────────────────
                # DMV tenant covers DMV + HR (HR always inherits DMV credentials).
                # Bank tenant may be the same as DMV — if so, all three apps share
                # one RP; otherwise DMV/HR share one RP and Bank gets its own.
                print("  [verify_setup] Local deployment: provisioning unified FIDO2 RPs...")

                _dmv_token = vs.get_access_token(dmv_verify_base_url, dmv_bootstrap_client_id, dmv_bootstrap_client_secret)

                _dmv_hr_origins = [dmv_rp_origin, hr_rp_origin]
                _bank_same_tenant = (bank_verify_base_url == dmv_verify_base_url)
                if _bank_same_tenant:
                    _dmv_hr_origins.append(bank_rp_origin)

                _unified_dmv_rp_uuid = vs.provision_fido2_rp(
                    dmv_verify_base_url, _dmv_token,
                    "localhost",
                    _dmv_hr_origins,
                    f"Digital Credentials demo apps (local) ({app_name_label})",
                )
                print(f"  [verify_setup] Unified DMV/HR FIDO2 RP (uuid={_unified_dmv_rp_uuid}, origins={_dmv_hr_origins})")

                if _bank_same_tenant:
                    _unified_bank_rp_uuid = _unified_dmv_rp_uuid
                else:
                    _bank_token = vs.get_access_token(bank_verify_base_url, bank_bootstrap_client_id, bank_bootstrap_client_secret)
                    _unified_bank_rp_uuid = vs.provision_fido2_rp(
                        bank_verify_base_url, _bank_token,
                        "localhost",
                        [bank_rp_origin],
                        f"Digital Credentials demo apps — Bank (local) ({app_name_label})",
                    )
                    print(f"  [verify_setup] Bank FIDO2 RP (uuid={_unified_bank_rp_uuid})")

            # Provision OIDC apps (all three paths — local and OpenShift).
            # For local, rp_hostname/rp_origin are passed but provision_app_suite
            # will create a per-app RP only on OpenShift; on local the RP UUIDs
            # are overridden below after provision_app_suite returns.
            dmv_creds = vs.provision_app_suite({
                "tenant": dmv_verify_base_url,
                "bootstrap_id": dmv_bootstrap_client_id,
                "bootstrap_secret": dmv_bootstrap_client_secret,
                "app_name": f"DMV ({app_name_label})",
                "app_url": dmv_app_url,
                "redirect_uri": f"{dmv_app_url}/logincallback",
                "logout_uri": f"{dmv_app_url}/logoutcallback",
                "rp_hostname": dmv_rp_hostname,
                "rp_origin": dmv_rp_origin,
                "is_bank": False,
                "project_name": app_name_label,
                "extra_redirect_uris": dmv_extra_redirect_uris,
                "skip_fido2_rp": _is_local,
            })

            hr_creds = vs.provision_app_suite({
                "tenant": hr_verify_base_url,
                "bootstrap_id": hr_bootstrap_client_id,
                "bootstrap_secret": hr_bootstrap_client_secret,
                "app_name": f"HR Portal ({app_name_label})",
                "app_url": hr_app_url,
                "redirect_uri": f"{hr_app_url}/logincallback",
                "logout_uri": f"{hr_app_url}/logoutcallback",
                "rp_hostname": hr_rp_hostname,
                "rp_origin": hr_rp_origin,
                "is_bank": False,
                "project_name": app_name_label,
                "skip_fido2_rp": _is_local,
            })

            bank_creds = vs.provision_app_suite({
                "tenant": bank_verify_base_url,
                "bootstrap_id": bank_bootstrap_client_id,
                "bootstrap_secret": bank_bootstrap_client_secret,
                "app_name": f"Bank ({app_name_label})",
                "app_url": bank_app_url,
                "redirect_uri": f"{bank_app_url}/logincallback",
                "logout_uri": f"{bank_app_url}/logoutcallback",
                "rp_hostname": bank_rp_hostname,
                "rp_origin": bank_rp_origin,
                "is_bank": True,
                "project_name": app_name_label,
                "bank_group_name": bank_group_name,
                "skip_fido2_rp": _is_local,
            })

            # Patch in the unified RP UUIDs for local deployments
            if _is_local:
                dmv_creds["fido2_rp_uuid"]  = _unified_dmv_rp_uuid
                hr_creds["fido2_rp_uuid"]   = _unified_dmv_rp_uuid
                bank_creds["fido2_rp_uuid"] = _unified_bank_rp_uuid

            # Provision the shared OID4VCI wallet application in the DMV tenant.
            # This is idempotent — skipped if it already exists.
            # Done inside the provisioning block so it shares the bootstrap token.
            print("Ensuring OID4VCI wallet application exists in IBM Verify...")
            _dmv_wallet_token = vs.get_access_token(
                dmv_verify_base_url, dmv_bootstrap_client_id, dmv_bootstrap_client_secret
            )
            oid4vci_wallet_client_id = vs.provision_wallet_app(dmv_verify_base_url, _dmv_wallet_token)

        except RuntimeError as exc:
            print(f"Error: IBM Verify provisioning failed: {exc}")
            sys.exit(1)

        print("IBM Verify provisioning complete.")

    # Derived convenience values
    dmv_redirect_url = f"{dmv_app_url}/logincallback"
    bank_redirect_url = f"{bank_app_url}/logincallback"
    hr_redirect_url = f"{hr_app_url}/logincallback"
    
    # If the account URL and token endpoint provided were for localhost, these need to be remapped to internal 
    # docker container network names within the .env file
    if agency_url == "https://localhost:8443/diagency":
        agency_url = "https://iviadcgw:8443/diagency"
    if oidc_token_endpoint == "https://localhost:8443/oauth2/token":
        oidc_token_endpoint = "https://iviadcgw:8443/oauth2/token"
    
    # Create the .env file content
    env_content = f"""# Account and token endpoints
ACCOUNT_URL={agency_url}
REACT_APP_ACCOUNT_URL={agency_url}
REACT_APP_TOKEN_ENDPOINT={oidc_token_endpoint}
NODE_ENV={node_env_value}

# DMV agent configuration
DMV_AGENT_NAME={DMV_AGENT_NAME}
DMV_AGENT_ID={dmv_agent_id}
REACT_APP_DMV_AGENT_ID={dmv_agent_id}
DMV_AGENT_CLIENT_ID={dmv_agent_client_id}
REACT_APP_DMV_AGENT_CLIENT_ID={dmv_agent_client_id}
DMV_AGENT_PASSWORD={dmv_agent_password}
REACT_APP_DMV_AGENT_PASSWORD={dmv_agent_password}
DMV_URL={dmv_app_url}
DMV_AGENT_DID={dmv_agent_did}

# Bank agent configuration
BANK_AGENT_NAME={BANK_AGENT_NAME}
BANK_AGENT_ID={bank_agent_id}
REACT_APP_BANK_AGENT_ID={bank_agent_id}
BANK_AGENT_CLIENT_ID={bank_agent_client_id}
REACT_APP_BANK_AGENT_CLIENT_ID={bank_agent_client_id}
BANK_AGENT_PASSWORD={bank_agent_password}
REACT_APP_BANK_AGENT_PASSWORD={bank_agent_password}
BANK_URL={bank_app_url}

# HR agent configuration
HR_AGENT_NAME={HR_AGENT_NAME}
HR_AGENT_ID={hr_agent_id}
REACT_APP_HR_AGENT_ID={hr_agent_id}
HR_AGENT_CLIENT_ID={hr_agent_client_id}
REACT_APP_HR_AGENT_CLIENT_ID={hr_agent_client_id}
HR_AGENT_PASSWORD={hr_agent_password}
REACT_APP_HR_AGENT_PASSWORD={hr_agent_password}
HR_URL={hr_app_url}
HR_AGENT_DID={hr_agent_did}

# IBM Verify DMV passkey configuration (provisioned)
IBM_VERIFY_BASE_URL={dmv_creds["tenant"]}
IBM_VERIFY_TOKEN_URL={dmv_creds["tenant"]}/v1.0/endpoint/default/token
IBM_VERIFY_CLIENT_ID={dmv_creds["api_client_id"]}
IBM_VERIFY_CLIENT_SECRET={dmv_creds["api_client_secret"]}
IBM_VERIFY_BANK_USERS_GROUP=
IBM_VERIFY_FIDO2_RELYING_PARTY_ID={dmv_creds["fido2_rp_uuid"]}
REACT_APP_DMV_CLIENT_ID={dmv_creds["oidc_client_id"]}
REACT_APP_DMV_CLIENT_SECRET={dmv_creds["oidc_client_secret"]}
REACT_APP_DMV_W3_ROOT={dmv_creds["tenant"]}
REACT_APP_DMV_REDIRECT_URL={dmv_redirect_url}
REACT_APP_DMV_LOGOUT_REDIRECT_URL={dmv_app_url}/logoutcallback

# IBM Verify Bank signup and FIDO2 passkey configuration (provisioned)
IBM_VERIFY_BANK_BASE_URL={bank_creds["tenant"]}
IBM_VERIFY_BANK_TOKEN_URL={bank_creds["tenant"]}/v1.0/endpoint/default/token
IBM_VERIFY_BANK_CLIENT_ID={bank_creds["api_client_id"]}
IBM_VERIFY_BANK_CLIENT_SECRET={bank_creds["api_client_secret"]}
IBM_VERIFY_BANK_USERS_GROUP={bank_creds["bank_group_name"]}
IBM_VERIFY_BANK_FIDO2_RELYING_PARTY_ID={bank_creds["fido2_rp_uuid"]}
REACT_APP_BANK_CLIENT_ID={bank_creds["oidc_client_id"]}
REACT_APP_BANK_CLIENT_SECRET={bank_creds["oidc_client_secret"]}
REACT_APP_BANK_W3_ROOT={bank_creds["tenant"]}
REACT_APP_BANK_REDIRECT_URL={bank_redirect_url}
REACT_APP_BANK_LOGOUT_REDIRECT_URL={bank_app_url}/logoutcallback

# IBM Verify HR passkey configuration (provisioned)
IBM_VERIFY_HR_BASE_URL={hr_creds["tenant"]}
IBM_VERIFY_HR_TOKEN_URL={hr_creds["tenant"]}/v1.0/endpoint/default/token
IBM_VERIFY_HR_CLIENT_ID={hr_creds["api_client_id"]}
IBM_VERIFY_HR_CLIENT_SECRET={hr_creds["api_client_secret"]}
IBM_VERIFY_HR_FIDO2_RELYING_PARTY_ID={hr_creds["fido2_rp_uuid"]}
REACT_APP_HR_CLIENT_ID={hr_creds["oidc_client_id"]}
REACT_APP_HR_CLIENT_SECRET={hr_creds["oidc_client_secret"]}
REACT_APP_HR_W3_ROOT={hr_creds["tenant"]}
REACT_APP_HR_REDIRECT_URL={hr_redirect_url}
REACT_APP_HR_LOGOUT_REDIRECT_URL={hr_app_url}/logoutcallback

# Credential configuration
CREDENTIAL_SCHEMA_ID={schema_id}
REACT_APP_CREDENTIAL_SCHEMA_ID={schema_id}
CREDENTIAL_DEFINITION_ID={credential_definition_id}
REACT_APP_CREDENTIAL_DEFINITION_ID={credential_definition_id}
HR_CREDENTIAL_SCHEMA_ID={hr_schema_id}
REACT_APP_HR_CREDENTIAL_SCHEMA_ID={hr_schema_id}
HR_CREDENTIAL_DEFINITION_ID={hr_credential_definition_id}
REACT_APP_HR_CREDENTIAL_DEFINITION_ID={hr_credential_definition_id}
EXCHANGE_TEMPLATE_ID={template_id}
REACT_APP_EXCHANGE_TEMPLATE_ID={template_id}
HR_EXCHANGE_TEMPLATE_ID={hr_template_id}
REACT_APP_HR_EXCHANGE_TEMPLATE_ID={hr_template_id}

# OID4VCI wallet application (pinned client ID, verified against IBM Verify at setup time)
OID4VCI_WALLET_CLIENT_ID={oid4vci_wallet_client_id}

"""
    
    # Write the combined .env file (retained for backwards compatibility)
    with open('.env', 'w') as f:
        f.write(env_content)

    # Write per-app env files (each with only that app's keys + provisioned IBM Verify credentials)
    bank_env_content = f"""# Account and token endpoints
ACCOUNT_URL={agency_url}
REACT_APP_ACCOUNT_URL={agency_url}
REACT_APP_TOKEN_ENDPOINT={oidc_token_endpoint}
NODE_ENV={node_env_value}

# Bank agent configuration
BANK_AGENT_NAME={BANK_AGENT_NAME}
BANK_AGENT_ID={bank_agent_id}
REACT_APP_BANK_AGENT_ID={bank_agent_id}
BANK_AGENT_CLIENT_ID={bank_agent_client_id}
REACT_APP_BANK_AGENT_CLIENT_ID={bank_agent_client_id}
BANK_AGENT_PASSWORD={bank_agent_password}
REACT_APP_BANK_AGENT_PASSWORD={bank_agent_password}

# Authentication configuration Bank (provisioned OIDC app)
REACT_APP_BANK_CLIENT_ID={bank_creds["oidc_client_id"]}
REACT_APP_BANK_CLIENT_SECRET={bank_creds["oidc_client_secret"]}
REACT_APP_BANK_W3_ROOT={bank_creds["tenant"]}
REACT_APP_BANK_REDIRECT_URL={bank_redirect_url}
REACT_APP_BANK_LOGOUT_REDIRECT_URL={bank_app_url}/logoutcallback

# Exchange template configuration
EXCHANGE_TEMPLATE_ID={template_id}
REACT_APP_EXCHANGE_TEMPLATE_ID={template_id}
HR_EXCHANGE_TEMPLATE_ID={hr_template_id}
REACT_APP_HR_EXCHANGE_TEMPLATE_ID={hr_template_id}

# IBM Verify Bank signup and FIDO2 passkey configuration (provisioned)
IBM_VERIFY_BASE_URL={bank_creds["tenant"]}
IBM_VERIFY_TOKEN_URL={bank_creds["tenant"]}/v1.0/endpoint/default/token
IBM_VERIFY_CLIENT_ID={bank_creds["api_client_id"]}
IBM_VERIFY_CLIENT_SECRET={bank_creds["api_client_secret"]}
IBM_VERIFY_BANK_USERS_GROUP={bank_creds["bank_group_name"]}
IBM_VERIFY_FIDO2_RELYING_PARTY_ID={bank_creds["fido2_rp_uuid"]}
PROJECT_NAME={project_name}

# OID4VCI wallet application (pinned client ID, verified against IBM Verify at setup time)
OID4VCI_WALLET_CLIENT_ID={oid4vci_wallet_client_id}
"""

    dmv_env_content = f"""# Account and token endpoints
ACCOUNT_URL={agency_url}
REACT_APP_ACCOUNT_URL={agency_url}
REACT_APP_TOKEN_ENDPOINT={oidc_token_endpoint}
NODE_ENV={node_env_value}

# DMV agent configuration
DMV_AGENT_NAME={DMV_AGENT_NAME}
DMV_AGENT_ID={dmv_agent_id}
REACT_APP_DMV_AGENT_ID={dmv_agent_id}
DMV_AGENT_CLIENT_ID={dmv_agent_client_id}
REACT_APP_DMV_AGENT_CLIENT_ID={dmv_agent_client_id}
DMV_AGENT_PASSWORD={dmv_agent_password}
REACT_APP_DMV_AGENT_PASSWORD={dmv_agent_password}
DMV_AGENT_DID={dmv_agent_did}

# Authentication configuration DMV (provisioned OIDC app)
REACT_APP_DMV_CLIENT_ID={dmv_creds["oidc_client_id"]}
REACT_APP_DMV_CLIENT_SECRET={dmv_creds["oidc_client_secret"]}
REACT_APP_DMV_W3_ROOT={dmv_creds["tenant"]}
REACT_APP_DMV_REDIRECT_URL={dmv_redirect_url}
REACT_APP_DMV_LOGOUT_REDIRECT_URL={dmv_app_url}/logoutcallback

# Credential configuration
CREDENTIAL_SCHEMA_ID={schema_id}
REACT_APP_CREDENTIAL_SCHEMA_ID={schema_id}
CREDENTIAL_DEFINITION_ID={credential_definition_id}
REACT_APP_CREDENTIAL_DEFINITION_ID={credential_definition_id}

# IBM Verify FIDO2 passkey configuration (provisioned)
IBM_VERIFY_BASE_URL={dmv_creds["tenant"]}
IBM_VERIFY_TOKEN_URL={dmv_creds["tenant"]}/v1.0/endpoint/default/token
IBM_VERIFY_CLIENT_ID={dmv_creds["api_client_id"]}
IBM_VERIFY_CLIENT_SECRET={dmv_creds["api_client_secret"]}
IBM_VERIFY_BANK_USERS_GROUP=
IBM_VERIFY_FIDO2_RELYING_PARTY_ID={dmv_creds["fido2_rp_uuid"]}

# OID4VCI wallet application (pinned client ID, verified against IBM Verify at setup time)
OID4VCI_WALLET_CLIENT_ID={oid4vci_wallet_client_id}
"""

    hr_env_content = f"""# Account and token endpoints
REACT_APP_ACCOUNT_URL={agency_url}
REACT_APP_TOKEN_ENDPOINT={oidc_token_endpoint}
NODE_ENV={node_env_value}

# HR agent configuration
HR_AGENT_NAME={HR_AGENT_NAME}
HR_AGENT_ID={hr_agent_id}
REACT_APP_HR_AGENT_ID={hr_agent_id}
HR_AGENT_CLIENT_ID={hr_agent_client_id}
REACT_APP_HR_AGENT_CLIENT_ID={hr_agent_client_id}
HR_AGENT_PASSWORD={hr_agent_password}
REACT_APP_HR_AGENT_PASSWORD={hr_agent_password}
HR_AGENT_DID={hr_agent_did}

# Authentication configuration HR (provisioned OIDC app)
REACT_APP_HR_CLIENT_ID={hr_creds["oidc_client_id"]}
REACT_APP_HR_CLIENT_SECRET={hr_creds["oidc_client_secret"]}
REACT_APP_HR_W3_ROOT={hr_creds["tenant"]}
REACT_APP_HR_REDIRECT_URL={hr_redirect_url}
REACT_APP_HR_LOGOUT_REDIRECT_URL={hr_app_url}/logoutcallback

# Credential configuration
HR_CREDENTIAL_SCHEMA_ID={hr_schema_id}
REACT_APP_HR_CREDENTIAL_SCHEMA_ID={hr_schema_id}
HR_CREDENTIAL_DEFINITION_ID={hr_credential_definition_id}
REACT_APP_HR_CREDENTIAL_DEFINITION_ID={hr_credential_definition_id}

# IBM Verify FIDO2 passkey configuration (provisioned)
IBM_VERIFY_BASE_URL={hr_creds["tenant"]}
IBM_VERIFY_TOKEN_URL={hr_creds["tenant"]}/v1.0/endpoint/default/token
IBM_VERIFY_CLIENT_ID={hr_creds["api_client_id"]}
IBM_VERIFY_CLIENT_SECRET={hr_creds["api_client_secret"]}
IBM_VERIFY_BANK_USERS_GROUP=
IBM_VERIFY_FIDO2_RELYING_PARTY_ID={hr_creds["fido2_rp_uuid"]}

# OID4VCI wallet application (pinned client ID, verified against IBM Verify at setup time)
OID4VCI_WALLET_CLIENT_ID={oid4vci_wallet_client_id}
"""

    with open('.env.bank', 'w') as f:
        f.write(bank_env_content)

    with open('.env.dmv', 'w') as f:
        f.write(dmv_env_content)

    with open('.env.hr', 'w') as f:
        f.write(hr_env_content)

    print("\n" + open('.env').read())

def _lookup_admin_client(base_url: str, bootstrap_token: str):
    """
    Find the diagency-admin API client and return its (client_id, client_secret).
    Mirrors the shell _get_saas_admin_client logic used during deploy.
    """
    admin_client_name = "diagency-admin"
    headers = {
        'Accept': 'application/json',
        'Authorization': f'Bearer {bootstrap_token}',
    }
    search_resp = _session.get(
        f"{base_url}/v1.0/apiclients?search=clientName%20contains%20%22{admin_client_name}%22",
        headers=headers,
        verify=get_verify_option(),
    )
    if search_resp.status_code != 200:
        print(f"Error: could not search for admin API client: {search_resp.text[:200]}")
        sys.exit(1)

    clients = search_resp.json().get('apiClients', [])
    identifier = clients[0].get('id') if clients else None

    if not identifier:
        print(f"Error: diagency-admin API client not found on {base_url}.")
        sys.exit(1)

    detail_resp = _session.get(
        f"{base_url}/v1.0/apiclients/{identifier}",
        headers=headers,
        verify=get_verify_option(),
    )
    if detail_resp.status_code != 200:
        print(f"Error: could not fetch admin API client details: {detail_resp.text[:200]}")
        sys.exit(1)

    body = detail_resp.json()
    client_id = body.get('clientId', '')
    client_secret = body.get('clientSecret', '')
    if not client_id or not client_secret:
        print(f"Error: diagency-admin API client is missing clientId/clientSecret.")
        sys.exit(1)

    return client_id, client_secret


def teardown_agents():
    """Delete the three dc-agency agents created by this script for the current project."""
    agency_url = os.environ.get('AGENCY_URL')
    oidc_token_endpoint = os.environ.get('OIDC_TOKEN_ENDPOINT')

    if not agency_url or not oidc_token_endpoint:
        print("Error: AGENCY_URL and OIDC_TOKEN_ENDPOINT environment variables must be provided.")
        sys.exit(1)

    admin_name = os.environ.get('ADMIN_NAME', '')
    admin_password = os.environ.get('ADMIN_PASSWORD', '')
    # admin_token_endpoint tracks which token endpoint matches the admin credentials.
    # Pre-set credentials (ADMIN_NAME/ADMIN_PASSWORD) were obtained against
    # oidc_token_endpoint; re-bootstrapped SaaS credentials authenticate against
    # the SaaS tenant endpoint, not the local one.
    admin_token_endpoint = oidc_token_endpoint

    # When admin credentials are not pre-set, re-bootstrap the diagency-admin
    # API client from IBM Verify using the DMV bootstrap credentials.
    # This path is taken for SaaS deployments where ADMIN_NAME/ADMIN_PASSWORD
    # are not exported by the shell.  For on-prem deployments common_functions.sh
    # passes ADMIN_NAME/ADMIN_PASSWORD explicitly so this branch is never entered.
    if not admin_name or not admin_password:
        bootstrap_id = os.environ.get('DMV_IBM_VERIFY_BOOTSTRAP_CLIENT_ID', '')
        bootstrap_secret = os.environ.get('DMV_IBM_VERIFY_BOOTSTRAP_CLIENT_SECRET', '')
        bootstrap_base_url = os.environ.get('DMV_IBM_VERIFY_BASE_URL', '')
        if not (bootstrap_id and bootstrap_secret and bootstrap_base_url):
            print("Error: ADMIN_NAME/ADMIN_PASSWORD not set and no bootstrap credentials "
                  "available for agent teardown.")
            sys.exit(1)
        print("Admin credentials not set — re-bootstrapping diagency-admin API client...")
        bootstrap_token_endpoint = f"{bootstrap_base_url}/v1.0/endpoint/default/token"
        bootstrap_token = get_access_token(bootstrap_token_endpoint, bootstrap_id, bootstrap_secret)
        if not bootstrap_token:
            print("Error: failed to obtain bootstrap access token for agent teardown.")
            sys.exit(1)
        admin_name, admin_password = _lookup_admin_client(bootstrap_base_url, bootstrap_token)
        # The re-bootstrapped admin client authenticates against the SaaS tenant,
        # not OIDC_TOKEN_ENDPOINT which for a local deploy points at a stopped container.
        admin_token_endpoint = f"{bootstrap_base_url}/oauth2/token"

    print("Getting an access token for agent teardown...")
    admin_access_token = get_access_token(admin_token_endpoint, admin_name, admin_password)
    if not admin_access_token:
        print("Error: failed to obtain an access token for agent teardown.")
        sys.exit(1)

    project_name = os.environ.get('PROJECT_NAME', 'local')
    agent_names = [
        f"{DMV_AGENT_NAME}_{project_name}",
        f"{BANK_AGENT_NAME}_{project_name}",
        f"{HR_AGENT_NAME}_{project_name}",
    ]

    headers = {
        'Accept': 'application/json',
        'Authorization': f'Bearer {admin_access_token}',
    }

    print("Fetching agent list from dc-agency...")
    response = _session.get(
        f"{agency_url}/v1.0/diagency/agents",
        headers=headers,
        verify=get_verify_option(),
    )
    if response.status_code != 200:
        print(f"Error: could not list agents ({response.status_code}): {response.text[:200]}")
        sys.exit(1)

    agents = response.json().get('items', [])
    deleted_any = False
    for agent_name in agent_names:
        agent_id = next((a.get('id') for a in agents if a.get('name') == agent_name), None)
        if agent_id is None:
            print(f"  [teardown] Agent '{agent_name}' not found — skipping.")
            continue
        del_resp = _session.delete(
            f"{agency_url}/v1.0/diagency/agents/{agent_id}?force=true",
            headers=headers,
            verify=get_verify_option(),
        )
        if del_resp.status_code in [200, 204]:
            print(f"  [teardown] Deleted agent '{agent_name}' ({agent_id}).")
            deleted_any = True
        else:
            print(f"  [teardown] WARNING: could not delete agent '{agent_name}' ({agent_id}): {del_resp.text[:200]}")

    if not deleted_any:
        print("  [teardown] No matching agents found to delete.")

    # Delete trust registries (remote_providers) whose name matches this project.
    # Each deploy creates one per issuer ("Association of DMV organisations VICAL (local)"
    # and "Association of HR organisations VICAL (local)").  Also handles the legacy
    # "Demo Vical (local)" name from earlier deploys so those are cleaned up too.
    registry_names = {
        _with_suffix("Association of DMV organisations VICAL", project_name),
        _with_suffix("Association of HR organisations VICAL", project_name),
        _with_suffix("Demo Vical", project_name),  # legacy name
    }
    print(f"Fetching trust registry list from dc-agency...")
    reg_list_url = f"{agency_url}/v1.0/diagency/trust/remote_providers/registries"
    response = _session.get(reg_list_url, headers=headers, verify=get_verify_option())
    if response.status_code != 200:
        print(f"  [teardown] WARNING: could not list trust registries ({response.status_code}): {response.text[:200]}")
    else:
        registries = response.json() if isinstance(response.json(), list) else response.json().get('items', [])
        deleted_registries = 0
        for reg in registries:
            reg_name = reg.get('name')
            if reg_name in registry_names:
                reg_id = reg.get('id')
                del_resp = _session.delete(
                    f"{reg_list_url}/{reg_id}",
                    headers=headers,
                    verify=get_verify_option(),
                )
                if del_resp.status_code in [200, 204]:
                    print(f"  [teardown] Deleted trust registry '{reg_name}' ({reg_id}).")
                    deleted_registries += 1
                else:
                    print(f"  [teardown] WARNING: could not delete trust registry '{reg_name}' ({reg_id}): {del_resp.text[:200]}")
        if deleted_registries == 0:
            print(f"  [teardown] No trust registries matching this project found to delete.")


if __name__ == "__main__":
    _DEBUG = '--debug' in sys.argv
    if '--teardown-agents' in sys.argv:
        teardown_agents()
    else:
        main()
