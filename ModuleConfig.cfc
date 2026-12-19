/**
 * Optional ColdBox module configuration for the Paymos CFML & BoxLang SDK.
 *
 * Exposes WireBox mappings under the `paymos` namespace (`PaymosCatalog@paymos`,
 * `CheckoutUrl@paymos`, `PaymosSigner@paymos`, `WebhookVerifier@paymos`,
 * `ProblemDetails@paymos`, `PaymosClient@paymos`) with zero ColdBox runtime
 * dependency when the SDK components are instantiated standalone.
 */
component {

	// Module metadata
	this.title              = "Paymos SDK for CFML & BoxLang";
	this.author             = "Paymos Labs";
	this.webURL             = "https://paymos.io/";
	this.description        = "Zero-dependency CFML and BoxLang SDK for Paymos crypto payments, HMAC-SHA256 signing, Hosted Checkout URL validation, and webhook verification.";
	this.version            = "1.0.0";
	this.modelNamespace     = "paymos";
	this.cfmapping          = "paymos";
	this.autoMapModels      = false;
	this.parseParentSettings = true;

	/**
	 * Configure default module settings (overridable via ColdBox moduleSettings[ "paymos-sdk" ]).
	 */
	public struct function configure() {
		variables.settings = {
			"apiKey"                : "",
			"apiSecret"             : "",
			"webhookSecret"         : "",
			"previousWebhookSecret" : "",
			"timeoutSeconds"        : 30,
			"maxRetries"            : 2,
			"baseDelayMs"           : 150,
			"maxResponseBytes"      : 4194304
		};
		return variables.settings;
	}

	/**
	 * Wire SDK models into ColdBox WireBox when running inside a ColdBox application.
	 * Accepts an optional explicit binder for standalone wiring/testing; safe no-op outside ColdBox.
	 */
	public void function onLoad( any binder ) {
		var activeBinder = "";
		if ( structKeyExists( arguments, "binder" ) && !isNull( arguments.binder ) && isObject( arguments.binder ) ) {
			activeBinder = arguments.binder;
		} else if ( structKeyExists( variables, "binder" ) && !isNull( variables.binder ) && isObject( variables.binder ) ) {
			activeBinder = variables.binder;
		} else {
			return;
		}
		var mappingPrefix = structKeyExists( variables, "moduleMapping" ) && len( variables.moduleMapping )
			? variables.moduleMapping & ".models."
			: "paymos.models.";

		var cfg = structKeyExists( variables, "settings" ) && isStruct( variables.settings )
			? variables.settings
			: configure();

		activeBinder
			.map( "PaymosCatalog@paymos" )
			.to( mappingPrefix & "PaymosCatalog" )
			.asSingleton();

		activeBinder
			.map( "CheckoutUrl@paymos" )
			.to( mappingPrefix & "CheckoutUrl" )
			.asSingleton();

		activeBinder
			.map( "PaymosSigner@paymos" )
			.to( mappingPrefix & "PaymosSigner" )
			.asSingleton();

		activeBinder
			.map( "WebhookVerifier@paymos" )
			.to( mappingPrefix & "WebhookVerifier" )
			.initArg( name = "defaultSecret", value = structKeyExists( cfg, "webhookSecret" ) ? cfg[ "webhookSecret" ] : "" )
			.initArg( name = "defaultPreviousSecret", value = structKeyExists( cfg, "previousWebhookSecret" ) ? cfg[ "previousWebhookSecret" ] : "" )
			.asSingleton();

		activeBinder
			.map( "ProblemDetails@paymos" )
			.to( mappingPrefix & "ProblemDetails" )
			.asSingleton();

		activeBinder
			.map( "PaymosClient@paymos" )
			.to( mappingPrefix & "PaymosClient" )
			.initArg( name = "apiKey", value = structKeyExists( cfg, "apiKey" ) ? cfg[ "apiKey" ] : "" )
			.initArg( name = "apiSecret", value = structKeyExists( cfg, "apiSecret" ) ? cfg[ "apiSecret" ] : "" )
			.initArg( name = "timeoutSeconds", value = structKeyExists( cfg, "timeoutSeconds" ) ? cfg[ "timeoutSeconds" ] : 30 )
			.initArg( name = "maxRetries", value = structKeyExists( cfg, "maxRetries" ) ? cfg[ "maxRetries" ] : 2 )
			.initArg( name = "baseDelayMs", value = structKeyExists( cfg, "baseDelayMs" ) ? cfg[ "baseDelayMs" ] : 150 )
			.initArg( name = "maxResponseBytes", value = structKeyExists( cfg, "maxResponseBytes" ) ? cfg[ "maxResponseBytes" ] : 4194304 )
			.asSingleton();
	}

	/**
	 * Module unload hook.
	 */
	public void function onUnload() {
		// Zero external resources held at module scope.
	}

}
