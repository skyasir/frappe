# Copyright (c) 2026, Frappe Technologies Pvt. Ltd. and Contributors
# License: MIT. See LICENSE

from urllib.parse import urlparse

from webauthn import (
	generate_authentication_options,
	generate_registration_options,
	verify_authentication_response,
	verify_registration_response,
)
from webauthn.helpers import base64url_to_bytes, bytes_to_base64url, options_to_json_dict
from webauthn.helpers.exceptions import InvalidAuthenticationResponse, InvalidRegistrationResponse
from webauthn.helpers.structs import (
	AuthenticatorSelectionCriteria,
	PublicKeyCredentialDescriptor,
	ResidentKeyRequirement,
	UserVerificationRequirement,
)

import frappe
from frappe import _
from frappe.rate_limiter import rate_limit
from frappe.utils import cint, get_fullname, get_url, now_datetime
from frappe.utils.data import sha256_hash

CHALLENGE_EXPIRY = 5 * 60  # seconds


@frappe.whitelist(methods=["GET"])
def get_passkeys(user: str) -> list[dict]:
	check_access(user)
	return frappe.get_all(
		"User Passkey",
		filters={"user": user},
		fields=["name", "device_name", "creation", "last_used_on"],
		order_by="creation desc, name",
	)


@frappe.whitelist(methods=["POST"])
def begin_registration() -> dict:
	"""Return the options the browser needs to create a passkey for the signed-in user."""
	check_enabled()
	user = frappe.session.user
	passkeys = frappe.get_all("User Passkey", filters={"user": user}, fields=["credential_id", "user_handle"])
	options = generate_registration_options(
		rp_id=get_rp_id(),
		rp_name=frappe.get_website_settings("app_name") or frappe.get_system_settings("app_name") or "Frappe",
		user_id=base64url_to_bytes(passkeys[0].user_handle) if passkeys else None,
		user_name=frappe.db.get_value("User", user, "email") or user,
		user_display_name=get_fullname(user),
		exclude_credentials=[
			PublicKeyCredentialDescriptor(id=base64url_to_bytes(passkey.credential_id))
			for passkey in passkeys
		],
		authenticator_selection=AuthenticatorSelectionCriteria(
			resident_key=ResidentKeyRequirement.REQUIRED,
			user_verification=UserVerificationRequirement.REQUIRED,
		),
	)
	token = store_challenge(options.challenge, user=user, user_handle=bytes_to_base64url(options.user.id))
	return {"token": token, "options": options_to_json_dict(options)}


@frappe.whitelist(methods=["POST"])
def finish_registration(token: str, credential: str | dict, device_name: str) -> None:
	check_enabled()
	challenge = pop_challenge(token)
	if challenge.get("user") != frappe.session.user:
		frappe.throw(_("Not permitted"), frappe.PermissionError)

	try:
		verified = verify_registration_response(
			credential=credential,
			expected_challenge=base64url_to_bytes(challenge["challenge"]),
			expected_rp_id=get_rp_id(),
			expected_origin=get_url(),
			require_user_verification=True,
		)
	except InvalidRegistrationResponse:
		frappe.throw(_("This passkey could not be verified. Please try again."), title=_("Passkey Not Added"))

	credential_id = bytes_to_base64url(verified.credential_id)
	frappe.get_doc(
		{
			"doctype": "User Passkey",
			"user": frappe.session.user,
			"device_name": device_name,
			"credential_id": credential_id,
			"public_key": bytes_to_base64url(verified.credential_public_key),
			"sign_count": verified.sign_count,
			"user_handle": challenge["user_handle"],
		}
	).insert(ignore_permissions=True, set_name=sha256_hash(credential_id))


@frappe.whitelist(methods=["POST"])
def rename_passkey(name: str, device_name: str) -> None:
	passkey = frappe.get_doc("User Passkey", name)
	check_access(passkey.user)
	passkey.device_name = device_name
	passkey.save(ignore_permissions=True)


@frappe.whitelist(methods=["POST"])
def remove_passkey(name: str) -> None:
	passkey = frappe.get_doc("User Passkey", name)
	check_access(passkey.user)
	passkey.delete(ignore_permissions=True)


@frappe.whitelist(allow_guest=True, methods=["POST"])  # nosemgrep: guest-whitelisted-method
@rate_limit(limit=30, seconds=60)
def begin_login() -> dict:
	"""Return the options the browser needs to sign in. They name no user: the browser lists the
	passkeys it holds for this site, so nobody can use this to find out who has one."""
	check_enabled()
	options = generate_authentication_options(
		rp_id=get_rp_id(), user_verification=UserVerificationRequirement.REQUIRED
	)
	return {"token": store_challenge(options.challenge), "options": options_to_json_dict(options)}


@frappe.whitelist(allow_guest=True, methods=["POST"])  # nosemgrep: guest-whitelisted-method
@rate_limit(limit=30, seconds=60)
def finish_login(token: str, credential: str | dict) -> None:
	"""Sign in the owner of the passkey. It stands in for the password and the second factor: the
	device checked a fingerprint, face or PIN before it signed the challenge."""
	check_enabled()
	challenge = pop_challenge(token)
	passkey = frappe.db.get_value(
		"User Passkey",
		sha256_hash(frappe.parse_json(credential)["id"]),
		["name", "user", "public_key", "sign_count"],
		as_dict=True,
	)
	if not passkey or challenge.get("user") or not frappe.db.get_value("User", passkey.user, "enabled"):
		fail_login()

	try:
		verified = verify_authentication_response(
			credential=credential,
			expected_challenge=base64url_to_bytes(challenge["challenge"]),
			expected_rp_id=get_rp_id(),
			expected_origin=get_url(),
			credential_public_key=base64url_to_bytes(passkey.public_key),
			credential_current_sign_count=passkey.sign_count,
			require_user_verification=True,
		)
	except InvalidAuthenticationResponse:
		fail_login()

	frappe.db.set_value(
		"User Passkey",
		passkey.name,
		{"sign_count": verified.new_sign_count, "last_used_on": now_datetime()},
		update_modified=False,
	)
	frappe.local.login_manager.login_as(passkey.user)


def check_enabled() -> None:
	if not cint(frappe.get_system_settings("login_with_passkey")):
		frappe.throw(_("Login with passkey is not enabled."), frappe.PermissionError)


def check_access(user: str) -> None:
	"""Users manage their own passkeys. Anyone who can edit a user can manage that user's."""
	if user != frappe.session.user:
		frappe.get_lazy_doc("User", user).check_permission("write")


def fail_login() -> None:
	frappe.throw(
		_("This passkey was not recognised. Sign in another way, then add it again."),
		frappe.AuthenticationError,
	)


def get_rp_id() -> str:
	return urlparse(get_url()).hostname


def store_challenge(challenge: bytes, **data: str) -> str:
	token = frappe.generate_hash(length=32)
	data["challenge"] = bytes_to_base64url(challenge)
	frappe.cache.set_value(f"passkey_challenge:{token}", data, expires_in_sec=CHALLENGE_EXPIRY)
	return token


def pop_challenge(token: str) -> dict:
	key = f"passkey_challenge:{token}"
	data = frappe.cache.get_value(key, expires=True)
	frappe.cache.delete_value(key)
	if not data:
		frappe.throw(_("This request has expired. Please try again."), frappe.AuthenticationError)
	return data
