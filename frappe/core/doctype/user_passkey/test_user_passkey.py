# Copyright (c) 2026, Frappe Technologies and Contributors
# See license.txt

import hashlib
import json
import os

import cbor2
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from webauthn.helpers import bytes_to_base64url

import frappe
from frappe import passkey
from frappe.auth import CookieManager, LoginManager
from frappe.tests import IntegrationTestCase
from frappe.utils import get_url, set_request

USER = "passkey-user@example.com"
OTHER_USER = "passkey-other@example.com"
MANAGER = "passkey-manager@example.com"

USER_PRESENT = 0x01
USER_VERIFIED = 0x04
HAS_CREDENTIAL = 0x40


class Device:
	"""Stands in for a fingerprint reader: holds one key and signs the challenges it is given."""

	def __init__(self):
		self.key = ec.generate_private_key(ec.SECP256R1())
		self.credential_id = os.urandom(32)
		self.sign_count = 0

	def create(self, options: dict, verified: bool = True) -> dict:
		point = self.key.public_key().public_numbers()
		public_key = {1: 2, 3: -7, -1: 1, -2: point.x.to_bytes(32, "big"), -3: point.y.to_bytes(32, "big")}
		auth_data = (
			self.auth_data(options["rp"]["id"], verified, HAS_CREDENTIAL)
			+ bytes(16)
			+ len(self.credential_id).to_bytes(2, "big")
			+ self.credential_id
			+ cbor2.dumps(public_key)
		)
		attestation = cbor2.dumps({"fmt": "none", "attStmt": {}, "authData": auth_data})
		return self.credential(
			clientDataJSON=self.client_data("webauthn.create", options["challenge"], get_url()),
			attestationObject=attestation,
		)

	def sign(self, options: dict, verified: bool = True, origin: str | None = None) -> dict:
		self.sign_count += 1
		auth_data = self.auth_data(options["rpId"], verified)
		client_data = self.client_data("webauthn.get", options["challenge"], origin or get_url())
		signed_data = auth_data + hashlib.sha256(client_data).digest()
		return self.credential(
			clientDataJSON=client_data,
			authenticatorData=auth_data,
			signature=self.key.sign(signed_data, ec.ECDSA(hashes.SHA256())),
		)

	def auth_data(self, rp_id: str, verified: bool, flags: int = 0) -> bytes:
		flags |= USER_PRESENT | (USER_VERIFIED if verified else 0)
		return hashlib.sha256(rp_id.encode()).digest() + bytes([flags]) + self.sign_count.to_bytes(4, "big")

	def client_data(self, type: str, challenge: str, origin: str) -> bytes:
		return json.dumps({"type": type, "challenge": challenge, "origin": origin}).encode()

	def credential(self, **response: bytes) -> dict:
		credential_id = bytes_to_base64url(self.credential_id)
		return {
			"id": credential_id,
			"rawId": credential_id,
			"type": "public-key",
			"response": {key: bytes_to_base64url(value) for key, value in response.items()},
		}


class TestUserPasskey(IntegrationTestCase):
	def setUp(self):
		super().setUp()
		self.user = self.create_user(USER)
		self.other_user = self.create_user(OTHER_USER)
		self.manager = self.create_user(MANAGER, "System Manager")
		frappe.db.delete("User Passkey")

		settings = self.change_settings("System Settings", login_with_passkey=1)
		settings.__enter__()
		self.addCleanup(settings.__exit__, None, None, None)
		self.addCleanup(frappe.set_user, "Administrator")

		set_request(path="/")
		self.addCleanup(setattr, frappe.local, "request", None)
		frappe.local.request_ip = "127.0.0.1"
		frappe.local.cookie_manager = CookieManager()
		frappe.local.login_manager = LoginManager()

		frappe.set_user(self.user)
		self.device = Device()

	def create_user(self, email: str, *roles: str) -> str:
		user = frappe.db.get_value("User", {"email": email})
		if not user:
			doc = frappe.get_doc(
				{"doctype": "User", "email": email, "first_name": "Passkey", "send_welcome_email": 0}
			).insert()
			doc.add_roles(*roles)
			user = doc.name
		return user

	def register(self, device: Device | None = None, **kwargs) -> str:
		begin = passkey.begin_registration()
		credential = (device or self.device).create(begin["options"], **kwargs)
		passkey.finish_registration(begin["token"], credential, "Office laptop")
		return passkey.get_passkeys(frappe.session.user)[0].name

	def sign_in(self, **kwargs) -> None:
		frappe.set_user("Guest")
		begin = passkey.begin_login()
		passkey.finish_login(begin["token"], self.device.sign(begin["options"], **kwargs))

	def test_sign_in_with_a_registered_passkey(self):
		self.register()
		self.sign_in()

		self.assertEqual(frappe.session.user, self.user)
		self.assertTrue(passkey.get_passkeys(self.user)[0].last_used_on)

	def test_unknown_passkey_is_rejected(self):
		self.assertRaises(frappe.AuthenticationError, self.sign_in)
		self.assertEqual(frappe.session.user, "Guest")

	def test_passkey_without_fingerprint_face_or_pin_is_rejected(self):
		self.assertRaises(frappe.ValidationError, self.register, verified=False)
		self.register()
		self.assertRaises(frappe.AuthenticationError, self.sign_in, verified=False)

	def test_signature_for_another_site_is_rejected(self):
		self.register()
		self.assertRaises(frappe.AuthenticationError, self.sign_in, origin="https://phishing.example.com")

	def test_challenge_works_once(self):
		self.register()
		frappe.set_user("Guest")
		begin = passkey.begin_login()
		credential = self.device.sign(begin["options"])
		passkey.finish_login(begin["token"], credential)
		self.assertRaises(frappe.AuthenticationError, passkey.finish_login, begin["token"], credential)

	def test_copied_passkey_is_rejected(self):
		self.register()
		self.device.sign_count = 5
		self.sign_in()
		self.device.sign_count = 2
		self.assertRaises(frappe.AuthenticationError, self.sign_in)

	def test_disabled_user_cannot_sign_in(self):
		self.register()
		frappe.db.set_value("User", self.user, "enabled", 0)
		self.addCleanup(frappe.db.set_value, "User", self.user, "enabled", 1)
		self.assertRaises(frappe.AuthenticationError, self.sign_in)

	def test_registration_belongs_to_the_user_who_started_it(self):
		begin = passkey.begin_registration()
		frappe.set_user(self.other_user)
		with self.assertRaises(frappe.PermissionError):
			passkey.finish_registration(begin["token"], self.device.create(begin["options"]), "Laptop")

	def test_second_device_is_added_to_the_same_account(self):
		first = passkey.begin_registration()
		passkey.finish_registration(first["token"], self.device.create(first["options"]), "Laptop")
		second = passkey.begin_registration()

		self.assertEqual(first["options"]["user"]["name"], USER)
		self.assertEqual(second["options"]["user"]["id"], first["options"]["user"]["id"])
		self.assertEqual(
			[credential["id"] for credential in second["options"]["excludeCredentials"]],
			[bytes_to_base64url(self.device.credential_id)],
		)

	def test_other_users_cannot_manage_a_passkey(self):
		name = self.register()
		frappe.set_user(self.other_user)
		self.assertRaises(frappe.PermissionError, passkey.get_passkeys, self.user)
		self.assertRaises(frappe.PermissionError, passkey.rename_passkey, name, "Mine")
		self.assertRaises(frappe.PermissionError, passkey.remove_passkey, name)

	def test_system_manager_can_remove_a_lost_device(self):
		name = self.register()
		frappe.set_user(self.manager)
		passkey.rename_passkey(name, "Lost laptop")
		self.assertEqual(passkey.get_passkeys(self.user)[0].device_name, "Lost laptop")
		passkey.remove_passkey(name)
		self.assertRaises(frappe.AuthenticationError, self.sign_in)

	def test_system_manager_cannot_write_a_passkey_directly(self):
		name = self.register()
		frappe.set_user(self.manager)
		doc = frappe.get_doc("User Passkey", name)
		doc.public_key = "forged"
		self.assertRaises(frappe.PermissionError, doc.save)
		self.assertRaises(frappe.PermissionError, frappe.copy_doc(doc).insert)

	def test_nothing_works_while_the_setting_is_off(self):
		self.register()
		with self.change_settings("System Settings", login_with_passkey=0):
			frappe.set_user(self.user)
			self.assertRaises(frappe.PermissionError, passkey.begin_registration)
			self.assertRaises(frappe.PermissionError, self.sign_in)

	def test_deleting_a_user_deletes_their_passkeys(self):
		self.register()
		frappe.set_user("Administrator")
		frappe.delete_doc("User", self.user)
		self.assertFalse(frappe.db.exists("User Passkey", {"user": self.user}))
