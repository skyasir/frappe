# Copyright (c) 2026, Frappe Technologies and contributors
# For license information, please see license.txt

from frappe.model.document import Document


class UserPasskey(Document):
	# begin: auto-generated types
	# This code is auto-generated. Do not modify anything in this block.

	from typing import TYPE_CHECKING

	if TYPE_CHECKING:
		from frappe.types import DF

		credential_id: DF.SmallText | None
		device_name: DF.Data
		last_used_on: DF.Datetime | None
		public_key: DF.SmallText | None
		sign_count: DF.Int
		user: DF.Link
		user_handle: DF.Data | None
	# end: auto-generated types

	_DOCTYPE_NAME = "User Passkey"
