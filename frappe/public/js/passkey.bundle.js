const call = (method, args) =>
	frappe.call({ method: `frappe.passkey.${method}`, type: "POST", args }).then((r) => r.message);

frappe.passkey = {
	is_supported() {
		return Boolean(window.PublicKeyCredential?.parseCreationOptionsFromJSON);
	},

	async register(device_name) {
		const { token, options } = await call("begin_registration");
		const credential = await navigator.credentials.create({
			publicKey: window.PublicKeyCredential.parseCreationOptionsFromJSON(options),
		});
		await call("finish_registration", { token, credential: credential.toJSON(), device_name });
	},

	/** Ask the browser for a passkey. Returns the arguments of `frappe.passkey.finish_login`. */
	async sign_in() {
		const { token, options } = await call("begin_login");
		const credential = await navigator.credentials.get({
			publicKey: window.PublicKeyCredential.parseRequestOptionsFromJSON(options),
		});
		return { token, credential: credential.toJSON() };
	},

	/** Text for an error the browser raised. Empty for a failed request, which shows its own. */
	get_error_message(error) {
		if (!(error instanceof DOMException)) return "";
		if (error.name === "InvalidStateError") {
			return __("This device already has a passkey for your account.");
		}
		if (error.name === "NotAllowedError") return __("Cancelled. No passkey was used.");
		return error.message;
	},
};
