"""Stable GHunt 2.3.4 email export used by SenderStack's local bridge.

GHunt 2.3.4's email --json path references removed Maps variables. This adapter
uses the same authenticated GHunt modules and serializes their supported public
results without copying Google credentials out of the local GHunt profile.
"""

import asyncio
import copy
import json
import sys
from pathlib import Path
from typing import Callable

from ghunt.apis.peoplepa import PeoplePaHttp
from ghunt.helpers import auth, calendar as gcalendar, gmaps, playgames
from ghunt.helpers.utils import get_httpx_client
from ghunt.objects.encoders import GHuntEncoder
from ghunt.parsers.people import Person


def _container_name(item: object) -> str | None:
    if not isinstance(item, dict):
        return None
    metadata = item.get("metadata")
    if not isinstance(metadata, dict):
        return None
    container = metadata.get("container")
    return container if isinstance(container, str) and container else None


def _filter_person_items(
    person_data: dict,
    field: str,
    label: str,
    warnings: list[str],
    validator: Callable[[dict], bool],
) -> None:
    items = person_data.get(field)
    if not isinstance(items, list):
        return
    valid_items = [
        item for item in items if isinstance(item, dict) and validator(item)
    ]
    skipped = len(items) - len(valid_items)
    person_data[field] = valid_items
    if skipped:
        warnings.append(
            f"GHunt skipped {skipped} malformed {label} "
            f"{'item' if skipped == 1 else 'items'} returned by Google."
        )


def sanitize_person_data(raw_person_data: dict) -> tuple[dict, list[str]]:
    """Remove malformed optional fields that crash GHunt 2.3.4's parser."""
    person_data = copy.deepcopy(raw_person_data)
    warnings: list[str] = []

    for field, label in (
        ("email", "email"),
        ("name", "name"),
        ("readOnlyProfileInfo", "profile-info"),
    ):
        _filter_person_items(
            person_data,
            field,
            label,
            warnings,
            lambda item: _container_name(item) is not None,
        )

    _filter_person_items(
        person_data,
        "photo",
        "profile-photo",
        warnings,
        lambda item: isinstance(item.get("url"), str) and bool(item["url"]),
    )
    _filter_person_items(
        person_data,
        "coverPhoto",
        "cover-photo",
        warnings,
        lambda item: _container_name(item) is not None
        and isinstance(item.get("imageUrl"), str)
        and bool(item["imageUrl"]),
    )
    _filter_person_items(
        person_data,
        "inAppReachability",
        "service-reachability",
        warnings,
        lambda item: _container_name(item) is not None
        and isinstance(item.get("appType"), str)
        and bool(item["appType"]),
    )

    identity_info = (
        person_data.get("metadata", {}).get("identityInfo", {})
        if isinstance(person_data.get("metadata"), dict)
        else {}
    )
    if isinstance(identity_info, dict):
        source_ids = identity_info.get("sourceIds")
        if isinstance(source_ids, list):
            valid_source_ids = [
                item
                for item in source_ids
                if isinstance(item, dict)
                and isinstance(item.get("container"), str)
                and bool(item["container"])
            ]
            skipped = len(source_ids) - len(valid_source_ids)
            identity_info["sourceIds"] = valid_source_ids
            if skipped:
                warnings.append(
                    f"GHunt skipped {skipped} malformed identity-source "
                    f"{'item' if skipped == 1 else 'items'} returned by Google."
                )

    return person_data, warnings


async def resilient_people_lookup(
    people: PeoplePaHttp,
    client,
    email: str,
) -> tuple[bool, Person, list[str]]:
    """Run GHunt's lookup while tolerating malformed optional profile fields."""
    parser_warnings: list[str] = []
    original_scrape = Person._scrape

    async def safe_scrape(self, as_client, person_data):
        sanitized, warnings = sanitize_person_data(person_data)
        parser_warnings.extend(warnings)
        await original_scrape(self, as_client, sanitized)

    Person._scrape = safe_scrape
    try:
        found, target = await people.people_lookup(
            client,
            email,
            params_template="max_details",
        )
        return found, target, parser_warnings
    finally:
        Person._scrape = original_scrape


async def lookup(email: str) -> dict:
    client = get_httpx_client()
    warnings: list[str] = []
    try:
        credentials = await auth.load_and_auth(client)
        people = PeoplePaHttp(credentials)
        found, target, parser_warnings = await resilient_people_lookup(
            people,
            client,
            email,
        )
        warnings.extend(parser_warnings)
        if not found:
            return {
                "status": "not-found",
                "warnings": ["GHunt did not find a Google account for this email."],
            }
        if "PROFILE" not in target.sourceIds:
            return {
                "status": "not-found",
                "warnings": [
                    "GHunt found a contact record, but it was not a public Google account."
                ],
            }

        player = None
        try:
            candidates = await playgames.search_player(credentials, client, email)
            if candidates:
                _, player = await playgames.get_player(
                    credentials,
                    client,
                    candidates[0].id,
                )
        except Exception as error:
            warnings.append(f"Google Play Games lookup was unavailable: {error}")

        maps_status = "unknown"
        maps_stats: dict[str, int] = {}
        try:
            maps_status, maps_stats = await gmaps.get_reviews(
                client,
                target.personId,
            )
        except Exception as error:
            warnings.append(f"Google Maps lookup was unavailable: {error}")

        calendar_details = None
        calendar_events = None
        try:
            calendar_found, calendar_details, calendar_events = (
                await gcalendar.fetch_all(credentials, client, email)
            )
            if not calendar_found:
                calendar_details = None
                calendar_events = None
        except Exception as error:
            warnings.append(f"Google Calendar lookup was unavailable: {error}")

        return {
            "status": "found",
            "warnings": warnings,
            "data": {
                "PROFILE_CONTAINER": {
                    "profile": target,
                    "play_games": player,
                    "maps": {
                        "status": maps_status,
                        "stats": maps_stats,
                    },
                    "calendar": {
                        "details": calendar_details,
                        "events": calendar_events,
                    }
                    if calendar_details is not None or calendar_events is not None
                    else None,
                }
            },
        }
    finally:
        await client.aclose()


async def main() -> int:
    if len(sys.argv) != 3:
        print("Usage: email_lookup.py <email> <output.json>", file=sys.stderr)
        return 2
    email = sys.argv[1].strip()
    output_path = Path(sys.argv[2])
    result = await lookup(email)
    output_path.write_text(
        json.dumps(result, cls=GHuntEncoder, indent=2),
        encoding="utf-8",
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(asyncio.run(main()))
