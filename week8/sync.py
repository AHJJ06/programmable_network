#!/usr/bin/env python3

import argparse
import ipaddress
import os
import random
import sys
import time
import uuid
from collections import Counter, defaultdict
from urllib.parse import urljoin

import requests
import yaml

from validate import validate


API = os.environ.get("LAB_API_URL", "http://api:8000")


class Client:
    """Client for communicating with the lab API."""

    def __init__(self):
        self.token = None
        self.requests = 0

    def login(self):
        """Obtain a fresh access token."""

        username = os.environ.get("LAB_USERNAME")
        password = os.environ.get("LAB_PASSWORD")

        if not username or not password:
            sys.exit("Set LAB_USERNAME and LAB_PASSWORD first.")

        self.requests += 1

        r = requests.post(
            f"{API}/api/v1/auth/token",
            json={
                "username": username,
                "password": password
            },
            timeout=5
        )

        r.raise_for_status()
        self.token = r.json()["token"]

        print(f"Logged in as {username}")

    def request(self, method, url, **kwargs):
        """Send a request with authentication and safe retry handling."""

        if self.token is None:
            self.login()

        method = method.upper()

        headers = kwargs.pop("headers", {})

        # POST is safe to retry only when it has an idempotency key.
        retry_safe = (
            method in ("GET", "PUT", "DELETE")
            or (
                method == "POST"
                and "Idempotency-Key" in headers
            )
        )

        if not retry_safe:
            raise ValueError(
                "POST requests must include an Idempotency-Key."
            )

        retries = 0
        reauthenticated = False

        while True:
            self.requests += 1

            request_headers = {
                **headers,
                "Authorization": f"Bearer {self.token}"
            }

            try:
                r = requests.request(
                    method,
                    url,
                    headers=request_headers,
                    timeout=5,
                    **kwargs
                )

            except (requests.ConnectionError, requests.Timeout):
                if retries >= 6:
                    raise

                wait = (2 ** retries) + random.uniform(0, 1)

                print(f"No response. Retrying in {wait:.2f}s")
                time.sleep(wait)

                retries += 1
                continue

            # Expired token: authenticate and retry.
            if r.status_code == 401 and not reauthenticated:
                self.login()
                reauthenticated = True
                continue

            # Rate limited: respect Retry-After.
            if r.status_code == 429:
                wait = float(r.headers.get("Retry-After", 1))

                print(f"429: waiting {wait}s")
                time.sleep(wait)
                continue

            # Server unavailable: exponential backoff.
            if r.status_code == 503:
                if retries >= 6:
                    r.raise_for_status()

                wait = (2 ** retries) + random.uniform(0, 1)

                print(f"503: retrying in {wait:.2f}s")
                time.sleep(wait)

                retries += 1
                continue

            r.raise_for_status()
            return r

    def get_all(self, endpoint):
        """Read all pages from an API endpoint."""

        url = f"{API}{endpoint}"
        items = []

        while url:
            r = self.request("GET", url)
            data = r.json()

            items.extend(data["items"])

            next_url = data["next"]
            url = urljoin(url, next_url) if next_url else None

        return items


def load_intent(filename):
    """Load intent.yaml wihtout validating its contents."""

    with open(filename, "r") as f:
        return yaml.safe_load(f)


def acl_key(entry):
    """Compare ACL configuration without the server-generated ID."""

    return (
        entry["action"],
        entry["src"],
        entry["dst"],
        entry["protocol"],
        entry.get("port"),
        entry["description"]
    )


def build_plan(intent, current_vlans, current_acl):
    """Compare current state against desired intent."""

    plan = []

    desired_vlans = {
        v["id"]: v for v in intent["vlans"]
    }

    existing_vlans = {
        v["id"]: v for v in current_vlans
    }

    # VLANs to create or update.
    for vlan_id, desired in desired_vlans.items():

        existing = existing_vlans.get(vlan_id)

        if existing is None:
            plan.append(("CREATE VLAN", desired))

        elif existing["name"] != desired["name"]:
            plan.append(("UPDATE VLAN", desired))

    # VLANs to delete. Never delete VLAN 1.
    for vlan_id, existing in existing_vlans.items():

        if vlan_id != 1 and vlan_id not in desired_vlans:
            plan.append(("DELETE VLAN", existing))

    # Compare ACL entries as a multiset.
    desired_groups = defaultdict(list)
    current_groups = defaultdict(list)

    for entry in intent["acl"]:
        desired_groups[acl_key(entry)].append(entry)

    for entry in current_acl:
        current_groups[acl_key(entry)].append(entry)

    all_keys = set(desired_groups) | set(current_groups)

    for key in all_keys:

        desired = desired_groups[key]
        existing = current_groups[key]

        # Remove unwanted duplicates or obsolete entries.
        for entry in existing[len(desired):]:
            plan.append(("DELETE ACL", entry))

        # Create missing entries.
        for entry in desired[len(existing):]:
            plan.append(("CREATE ACL", entry))

    return plan


def print_plan(plan):
    """Display planned changes."""

    print("\nSynchronization plan:")

    if not plan:
        print("  No changes required. API already matches intent.")
        return

    for action, data in plan:

        if "VLAN" in action:
            print(
                f"  {action}: "
                f"ID={data['id']}, name={data['name']}"
            )

        else:
            if "id" in data:
                print(
                    f"  {action}: "
                    f"ID={data['id']}, "
                    f"description={data['description']}"
                )
            else:
                print(
                    f"  {action}: "
                    f"description={data['description']}"
                )

    print(f"\nTotal changes: {len(plan)}")


def apply_plan(client, plan):
    """Apply the planned changes using retry-safe operations."""

    for action, data in plan:

        if action == "CREATE VLAN":

            client.request(
                "POST",
                f"{API}/api/v1/vlans",
                json=data,
                headers={
                    "Idempotency-Key": f"vlan-{uuid.uuid4().hex}"
                }
            )

        elif action == "UPDATE VLAN":

            client.request(
                "PUT",
                f"{API}/api/v1/vlans/{data['id']}",
                json={"name": data["name"]}
            )

        elif action == "DELETE VLAN":

            client.request(
                "DELETE",
                f"{API}/api/v1/vlans/{data['id']}"
            )

        elif action == "CREATE ACL":

            client.request(
                "POST",
                f"{API}/api/v1/acl/entries",
                json=data,
                headers={
                    "Idempotency-Key": f"acl-{uuid.uuid4().hex}"
                }
            )

        elif action == "DELETE ACL":

            client.request(
                "DELETE",
                f"{API}/api/v1/acl/entries/{data['id']}"
            )

        print(f"Applied: {action}")


def check_state(client, intent):
    """Read the API again and verify the final state."""

    actual_vlans = client.get_all("/api/v1/vlans")
    actual_acl = client.get_all("/api/v1/acl/entries")

    expected_vlans = {
        v["id"]: v["name"] for v in intent["vlans"]
    }

    actual_vlan_map = {
        v["id"]: v["name"]
        for v in actual_vlans
        if v["id"] != 1
    }

    # Include VLAN 1 in the actual state but exclude it from
    # the desired VLAN comparison.
    vlan_ok = actual_vlan_map == expected_vlans

    expected_acl = Counter(
        acl_key(e) for e in intent["acl"]
    )

    actual_acl_counts = Counter(
        acl_key(e) for e in actual_acl
    )

    acl_ok = actual_acl_counts == expected_acl

    print("\nVerification:")

    print(
        f"  VLANs: {'MATCH' if vlan_ok else 'MISMATCH'}"
    )

    print(
        f"  ACLs:  {'MATCH' if acl_ok else 'MISMATCH'}"
    )

    if vlan_ok and acl_ok:
        print("\nSUCCESS: API matches intent.yaml")
        return True

    print("\nERROR: API does not match intent.yaml")
    return False


def main():

    parser = argparse.ArgumentParser(
        description="Synchronize lab API with network intent."
    )

    parser.add_argument("intent", help="YAML intent file")
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Print the plan without changing the API"
    )

    args = parser.parse_args()

    try:
        intent = load_intent(args.intent)

        # Validate intent before making any API requests.
        validate(args.intent)

        print("INTENT VALID.")

        # Only connect to API after validation succeeds.
        client = Client()

        current_vlans = client.get_all("/api/v1/vlans")
        current_acl = client.get_all("/api/v1/acl/entries")

        print(
            f"\nRead {len(current_vlans)} VLANs "
            f"and {len(current_acl)} ACL entries."
        )

        plan = build_plan(intent, current_vlans, current_acl)

        print_plan(plan)

        if args.dry_run:
            print("\nDRY RUN: No changes made.")
            return

        if plan:
            apply_plan(client, plan)
        else:
            print("\nNothing to apply.")

        success = check_state(client, intent)

        print(f"\nTotal HTTP requests: {client.requests}")

        if not success:
            sys.exit(1)

    except (ValueError, KeyError, requests.RequestException) as e:
        sys.exit(f"ERROR: {e}")


if __name__ == "__main__":
    main()
