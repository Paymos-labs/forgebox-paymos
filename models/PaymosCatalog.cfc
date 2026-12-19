/**
 * Canonical Paymos Merchant API v1 metadata, asset and network catalogs, 45 ISO 4217 fiat
 * currency minor units, 9 invoice lifecycle statuses, and 18 webhook event types.
 *
 * Paymos is a custodial crypto payment processor with unified double-entry merchant balances
 * per asset (kept separately in the Paymos ledger) and self-serve onboarding with no KYC or
 * KYB gating Sandbox or Production at sign-up. It supports 4 stablecoins (USDT, USDC, USD1,
 * DAI; 2 invoice decimal places) and 1 gold-backed asset (XAUT; 6 invoice decimal places,
 * strictly separate from stablecoins) across 13 mainnet invoice deposit networks (11 Payment
 * Channel and withdrawal networks; NEAR and SUI are deposit-only), invoicing in 45 ISO 4217
 * fiat currencies or supported crypto assets, with a 1.0% standard incoming processing fee
 * (down to 0.3% on request for high-volume merchants) and zero Paymos withdrawal commission
 * (disclosed subsidised network fee only).
 */
component output="false" {

	// Canonical API & Checkout endpoints
	this.API_BASE_URL                     = "https://api.paymos.io";
	this.API_HOST                         = "api.paymos.io";
	this.DASHBOARD_URL                    = "https://app.paymos.io";
	this.CHECKOUT_BASE_URL                = "https://checkout.paymos.io/invoice/";
	this.SHORT_CHECKOUT_BASE_URL          = "https://pay.paymos.io/i/";
	this.ERROR_CODES_DOCS_URL             = "https://paymos.io/docs/errors/codes";

	// Canonical HTTP headers & auth scheme
	this.AUTHORIZATION_HEADER             = "Authorization";
	this.AUTHORIZATION_SCHEME_PREFIX      = "HMAC-SHA256 ";
	this.REQUEST_TIMESTAMP_HEADER         = "X-Request-Timestamp";
	this.WEBHOOK_SIGNATURE_HEADER         = "X-Webhook-Signature";
	this.IDEMPOTENCY_KEY_HEADER           = "Idempotency-Key";

	// SDK identification
	this.SDK_VERSION                      = "1.0.0";
	this.USER_AGENT                       = "paymos-cfml/1.0.0";

	// Protocol bounds
	this.MAX_UNIX_TIMESTAMP               = 999999999999;
	this.DEFAULT_WEBHOOK_TOLERANCE_SECONDS = 300;
	this.MIN_WEBHOOK_TOLERANCE_SECONDS    = 0;
	this.MAX_WEBHOOK_TOLERANCE_SECONDS    = 86400;
	this.MAX_WEBHOOK_PAYLOAD_BYTES        = 1048576;
	this.MAX_WEBHOOK_HEADER_BYTES         = 4096;
	this.MAX_PROBLEM_BODY_BYTES           = 1048576;
	this.DEFAULT_MAX_RETRIES              = 2;
	this.DEFAULT_BASE_DELAY_MS            = 150;
	this.DEFAULT_MAX_PAGES                = 100;

	// Canonical pricing & product model metadata
	this.CUSTODIAL_MODEL                  = "custodial";
	this.ONBOARDING_MODEL                 = "self-serve";
	this.STANDARD_INCOMING_FEE_PERCENT    = "1.0";
	this.HIGH_VOLUME_INCOMING_FEE_PERCENT = "0.3";
	this.WITHDRAWAL_COMMISSION_PERCENT    = "0";

	public any function init() {
		variables.jPattern = createObject( "java", "java.util.regex.Pattern" );
		variables.jCharacter = createObject( "java", "java.lang.Character" );
		variables.jRoundingUnnecessary = createObject( "java", "java.math.RoundingMode" ).UNNECESSARY;
		variables.strictDecimalPattern = variables.jPattern.compile( "\A(?:0|[1-9]\d{0,19})(?:\.\d{1,18})?\z" );

		// 4 stablecoins (2dp) strictly separate from 1 gold-backed asset XAUT (6dp)
		variables.stablecoins = [ "USDT", "USDC", "USD1", "DAI" ];
		variables.goldBackedAssets = [ "XAUT" ];

		variables.supportedAssets = [
			{ "symbol": "USDT", "category": "Stablecoin", "invoiceDecimals": 2, "description": "Tether USD stablecoin" },
			{ "symbol": "USDC", "category": "Stablecoin", "invoiceDecimals": 2, "description": "USD Coin stablecoin" },
			{ "symbol": "USD1", "category": "Stablecoin", "invoiceDecimals": 2, "description": "USD1 stablecoin" },
			{ "symbol": "DAI",  "category": "Stablecoin", "invoiceDecimals": 2, "description": "DAI stablecoin" },
			{ "symbol": "XAUT", "category": "Gold-backed asset", "invoiceDecimals": 6, "description": "Tether Gold (gold-backed asset)" }
		];

		variables.cryptoAssetDecimals = structNew( "ordered" );
		variables.cryptoAssetDecimals[ "USDT" ] = 2;
		variables.cryptoAssetDecimals[ "USDC" ] = 2;
		variables.cryptoAssetDecimals[ "USD1" ] = 2;
		variables.cryptoAssetDecimals[ "DAI" ]  = 2;
		variables.cryptoAssetDecimals[ "XAUT" ] = 6;

		// Full on-chain withdrawal decimal precision per crypto asset (USDT/USDC/XAUT: 6dp; USD1/DAI: 18dp)
		variables.cryptoWithdrawalDecimals = structNew( "ordered" );
		variables.cryptoWithdrawalDecimals[ "USDT" ] = 6;
		variables.cryptoWithdrawalDecimals[ "USDC" ] = 6;
		variables.cryptoWithdrawalDecimals[ "USD1" ] = 18;
		variables.cryptoWithdrawalDecimals[ "DAI" ]  = 18;
		variables.cryptoWithdrawalDecimals[ "XAUT" ] = 6;

		// 13 mainnet invoice deposit networks; 11 Payment Channel & withdrawal networks (NEAR, SUI deposit-only)
		variables.supportedNetworks = [
			{ "code": "TRC20",    "displayName": "Tron",            "invoiceDepositsEnabled": true, "paymentChannelsEnabled": true,  "withdrawalsEnabled": true,  "depositOnly": false },
			{ "code": "ERC20",    "displayName": "Ethereum",        "invoiceDepositsEnabled": true, "paymentChannelsEnabled": true,  "withdrawalsEnabled": true,  "depositOnly": false },
			{ "code": "BEP20",    "displayName": "BNB Smart Chain", "invoiceDepositsEnabled": true, "paymentChannelsEnabled": true,  "withdrawalsEnabled": true,  "depositOnly": false },
			{ "code": "POLYGON",  "displayName": "Polygon",         "invoiceDepositsEnabled": true, "paymentChannelsEnabled": true,  "withdrawalsEnabled": true,  "depositOnly": false },
			{ "code": "ARBITRUM", "displayName": "Arbitrum",        "invoiceDepositsEnabled": true, "paymentChannelsEnabled": true,  "withdrawalsEnabled": true,  "depositOnly": false },
			{ "code": "OPTIMISM", "displayName": "Optimism",        "invoiceDepositsEnabled": true, "paymentChannelsEnabled": true,  "withdrawalsEnabled": true,  "depositOnly": false },
			{ "code": "BASE",     "displayName": "Base",            "invoiceDepositsEnabled": true, "paymentChannelsEnabled": true,  "withdrawalsEnabled": true,  "depositOnly": false },
			{ "code": "TON",      "displayName": "TON",             "invoiceDepositsEnabled": true, "paymentChannelsEnabled": true,  "withdrawalsEnabled": true,  "depositOnly": false },
			{ "code": "AVAX",     "displayName": "Avalanche",       "invoiceDepositsEnabled": true, "paymentChannelsEnabled": true,  "withdrawalsEnabled": true,  "depositOnly": false },
			{ "code": "SOL",      "displayName": "Solana",          "invoiceDepositsEnabled": true, "paymentChannelsEnabled": true,  "withdrawalsEnabled": true,  "depositOnly": false },
			{ "code": "NEAR",     "displayName": "NEAR",            "invoiceDepositsEnabled": true, "paymentChannelsEnabled": false, "withdrawalsEnabled": false, "depositOnly": true  },
			{ "code": "SUI",      "displayName": "Sui",             "invoiceDepositsEnabled": true, "paymentChannelsEnabled": false, "withdrawalsEnabled": false, "depositOnly": true  },
			{ "code": "PLASMA",   "displayName": "Plasma",          "invoiceDepositsEnabled": true, "paymentChannelsEnabled": true,  "withdrawalsEnabled": true,  "depositOnly": false }
		];

		variables.invoiceDepositNetworks = [
			"TRC20", "ERC20", "BEP20", "POLYGON", "ARBITRUM", "OPTIMISM",
			"BASE", "TON", "AVAX", "SOL", "NEAR", "SUI", "PLASMA"
		];
		variables.paymentChannelNetworks = [
			"TRC20", "ERC20", "BEP20", "POLYGON", "ARBITRUM", "OPTIMISM",
			"BASE", "TON", "AVAX", "SOL", "PLASMA"
		];
		variables.withdrawalNetworks = [
			"TRC20", "ERC20", "BEP20", "POLYGON", "ARBITRUM", "OPTIMISM",
			"BASE", "TON", "AVAX", "SOL", "PLASMA"
		];
		variables.depositOnlyNetworks = [ "NEAR", "SUI" ];

		// All 45 ISO 4217 fiat invoicing currencies mapped to exact minor-unit decimal precision
		variables.fiatCurrencies = structNew( "ordered" );
		var twoDecimalFiats = [
			"USD", "EUR", "GBP", "CHF", "CAD", "AUD", "NZD",
			"PLN", "CZK", "DKK", "SEK", "NOK", "HUF",
			"RUB", "UAH", "GEL",
			"CNY", "HKD", "INR", "IDR", "MYR", "PHP", "THB", "PKR", "SGD",
			"BRL", "MXN", "ARS",
			"TRY", "AED", "ILS", "NGN", "ZAR",
			"BDT", "BMD", "LKR", "MMK", "SAR", "TWD"
		];
		for ( var code in twoDecimalFiats ) {
			variables.fiatCurrencies[ code ] = 2;
		}
		for ( var zeroCode in [ "JPY", "KRW", "VND", "CLP" ] ) {
			variables.fiatCurrencies[ zeroCode ] = 0;
		}
		for ( var threeCode in [ "BHD", "KWD" ] ) {
			variables.fiatCurrencies[ threeCode ] = 3;
		}

		// Exact 9 canonical InvoiceStatus states
		variables.invoiceStatuses = [
			{ "wireValue": "awaiting_client",   "displayLabel": "Awaiting client",     "terminal": false, "paid": false },
			{ "wireValue": "awaiting_payment",  "displayLabel": "Awaiting payment",    "terminal": false, "paid": false },
			{ "wireValue": "confirming",        "displayLabel": "Confirming",          "terminal": false, "paid": false },
			{ "wireValue": "underpaid_waiting", "displayLabel": "Underpaid (waiting)", "terminal": false, "paid": false },
			{ "wireValue": "paid",              "displayLabel": "Paid",                "terminal": true,  "paid": true  },
			{ "wireValue": "paid_over",         "displayLabel": "Paid (overpaid)",     "terminal": true,  "paid": true  },
			{ "wireValue": "underpaid",         "displayLabel": "Underpaid",           "terminal": true,  "paid": false },
			{ "wireValue": "expired",           "displayLabel": "Expired",             "terminal": true,  "paid": false },
			{ "wireValue": "cancelled",         "displayLabel": "Cancelled",           "terminal": true,  "paid": false }
		];
		variables.invoiceStatusMap = structNew( "ordered" );
		for ( var st in variables.invoiceStatuses ) {
			variables.invoiceStatusMap[ st[ "wireValue" ] ] = st;
		}

		// Exact 18 canonical webhook event types (9 invoice + 6 withdrawal + 3 payment channel deposit)
		variables.invoiceWebhookEvents = [
			"invoice.awaiting_payment",
			"invoice.confirming",
			"invoice.underpaid_waiting",
			"invoice.paid",
			"invoice.paid_over",
			"invoice.underpaid",
			"invoice.expired",
			"invoice.cancelled",
			"invoice.paid_late"
		];
		variables.withdrawalWebhookEvents = [
			"withdrawal.created",
			"withdrawal.processing",
			"withdrawal.completed",
			"withdrawal.failed",
			"withdrawal.cancelled",
			"withdrawal.completion_rewound"
		];
		variables.paymentChannelWebhookEvents = [
			"payment_channel.deposit.confirming",
			"payment_channel.deposit.reorged",
			"payment_channel.deposit.confirmed"
		];
		variables.webhookEvents = [];
		for ( var ev in variables.invoiceWebhookEvents ) {
			arrayAppend( variables.webhookEvents, ev );
		}
		for ( var ev2 in variables.withdrawalWebhookEvents ) {
			arrayAppend( variables.webhookEvents, ev2 );
		}
		for ( var ev3 in variables.paymentChannelWebhookEvents ) {
			arrayAppend( variables.webhookEvents, ev3 );
		}

		// Exact contract HTTP status to error category map
		variables.httpErrorCategories = structNew( "ordered" );
		variables.httpErrorCategories[ "400" ] = "validation";
		variables.httpErrorCategories[ "401" ] = "authentication";
		variables.httpErrorCategories[ "403" ] = "permission";
		variables.httpErrorCategories[ "404" ] = "not_found";
		variables.httpErrorCategories[ "409" ] = "conflict";
		variables.httpErrorCategories[ "410" ] = "gone";
		variables.httpErrorCategories[ "429" ] = "rate_limit";
		variables.httpErrorCategories[ "500" ] = "server";
		variables.httpErrorCategories[ "503" ] = "unavailable";

		// Lookup sets for O(1) exact checks
		variables.stablecoinSet = buildExactSet( variables.stablecoins );
		variables.goldBackedSet = buildExactSet( variables.goldBackedAssets );
		variables.invoiceNetworkSet = buildExactSet( variables.invoiceDepositNetworks );
		variables.channelNetworkSet = buildExactSet( variables.paymentChannelNetworks );
		variables.withdrawalNetworkSet = buildExactSet( variables.withdrawalNetworks );
		variables.depositOnlyNetworkSet = buildExactSet( variables.depositOnlyNetworks );
		variables.webhookEventSet = buildExactSet( variables.webhookEvents );

		return this;
	}

	public array function getStablecoins() {
		return duplicate( variables.stablecoins );
	}

	public array function getGoldBackedAssets() {
		return duplicate( variables.goldBackedAssets );
	}

	public array function getSupportedAssets() {
		return duplicate( variables.supportedAssets );
	}

	public struct function getCryptoAssetDecimals() {
		return duplicate( variables.cryptoAssetDecimals );
	}

	public struct function getCryptoWithdrawalDecimals() {
		return duplicate( variables.cryptoWithdrawalDecimals );
	}

	public array function getSupportedNetworks() {
		return duplicate( variables.supportedNetworks );
	}

	public array function getInvoiceDepositNetworks() {
		return duplicate( variables.invoiceDepositNetworks );
	}

	public array function getPaymentChannelNetworks() {
		return duplicate( variables.paymentChannelNetworks );
	}

	public array function getWithdrawalNetworks() {
		return duplicate( variables.withdrawalNetworks );
	}

	public array function getDepositOnlyNetworks() {
		return duplicate( variables.depositOnlyNetworks );
	}

	public struct function getFiatCurrencies() {
		return duplicate( variables.fiatCurrencies );
	}

	public array function getInvoiceStatuses() {
		return duplicate( variables.invoiceStatuses );
	}

	public array function getInvoiceWebhookEvents() {
		return duplicate( variables.invoiceWebhookEvents );
	}

	public array function getWithdrawalWebhookEvents() {
		return duplicate( variables.withdrawalWebhookEvents );
	}

	public array function getPaymentChannelWebhookEvents() {
		return duplicate( variables.paymentChannelWebhookEvents );
	}

	public array function getWebhookEvents() {
		return duplicate( variables.webhookEvents );
	}

	public struct function getHttpErrorCategories() {
		return duplicate( variables.httpErrorCategories );
	}

	/**
	 * Returns canonical Paymos pricing, custodial, and onboarding truth metadata.
	 */
	public struct function getProductMetadata() {
		var meta = structNew( "ordered" );
		meta[ "apiBaseUrl" ] = this.API_BASE_URL;
		meta[ "dashboardUrl" ] = this.DASHBOARD_URL;
		meta[ "custodialModel" ] = this.CUSTODIAL_MODEL;
		meta[ "onboardingModel" ] = this.ONBOARDING_MODEL;
		meta[ "kycRequiredAtSignup" ] = false;
		meta[ "standardIncomingFeePercent" ] = this.STANDARD_INCOMING_FEE_PERCENT;
		meta[ "highVolumeIncomingFeePercent" ] = this.HIGH_VOLUME_INCOMING_FEE_PERCENT;
		meta[ "withdrawalCommissionPercent" ] = this.WITHDRAWAL_COMMISSION_PERCENT;
		meta[ "stablecoinCount" ] = arrayLen( variables.stablecoins );
		meta[ "goldBackedAssetCount" ] = arrayLen( variables.goldBackedAssets );
		meta[ "invoiceDepositNetworkCount" ] = arrayLen( variables.invoiceDepositNetworks );
		meta[ "paymentChannelNetworkCount" ] = arrayLen( variables.paymentChannelNetworks );
		meta[ "withdrawalNetworkCount" ] = arrayLen( variables.withdrawalNetworks );
		meta[ "fiatCurrencyCount" ] = structCount( variables.fiatCurrencies );
		meta[ "invoiceStatusCount" ] = arrayLen( variables.invoiceStatuses );
		meta[ "webhookEventCount" ] = arrayLen( variables.webhookEvents );
		return meta;
	}

	/**
	 * Returns true iff symbol is one of the 4 supported stablecoins (USDT, USDC, USD1, DAI).
	 * Always returns false for gold-backed XAUT.
	 */
	public boolean function isStablecoin( required any symbol ) {
		if ( !isCleanToken( arguments.symbol ) ) {
			return false;
		}
		var norm = uCase( trim( arguments.symbol ) );
		return structKeyExists( variables.stablecoinSet, norm );
	}

	/**
	 * Returns true iff symbol is the gold-backed asset XAUT.
	 */
	public boolean function isGoldBackedAsset( required any symbol ) {
		if ( !isCleanToken( arguments.symbol ) ) {
			return false;
		}
		var norm = uCase( trim( arguments.symbol ) );
		return structKeyExists( variables.goldBackedSet, norm );
	}

	/**
	 * Returns true iff symbol is one of the 5 supported Paymos crypto settlement assets.
	 */
	public boolean function isCryptoAsset( required any symbol ) {
		if ( !isCleanToken( arguments.symbol ) ) {
			return false;
		}
		var norm = uCase( trim( arguments.symbol ) );
		return structKeyExists( variables.cryptoAssetDecimals, norm );
	}

	/**
	 * Returns true iff code is one of the 45 supported ISO 4217 fiat invoicing currencies.
	 */
	public boolean function isFiatCurrency( required any code ) {
		if ( !isCleanToken( arguments.code ) ) {
			return false;
		}
		var norm = uCase( trim( arguments.code ) );
		return structKeyExists( variables.fiatCurrencies, norm );
	}

	/**
	 * Returns true iff code is a supported Paymos invoice currency (45 fiats, 4 stablecoins, or XAUT).
	 */
	public boolean function isSupportedInvoiceCurrency( required any code ) {
		return isCryptoAsset( arguments.code ) || isFiatCurrency( arguments.code );
	}

	/**
	 * Returns exact maximum decimal precision (0, 2, 3, or 6) for a supported Paymos currency.
	 */
	public numeric function getCurrencyDecimals( required any currency ) {
		if ( isNull( arguments.currency ) || !isSimpleValue( arguments.currency ) ) {
			throw( type = "Paymos.ValidationError", message = "Currency code is required." );
		}
		var raw = javaCast( "string", arguments.currency );
		if ( hasControlChar( raw ) || hasUnpairedSurrogate( raw ) ) {
			throw( type = "Paymos.ValidationError", message = "Currency code must not contain control characters or unpaired surrogates." );
		}
		var norm = uCase( trim( raw ) );
		if ( !len( norm ) ) {
			throw( type = "Paymos.ValidationError", message = "Currency code is required." );
		}
		if ( structKeyExists( variables.cryptoAssetDecimals, norm ) ) {
			return variables.cryptoAssetDecimals[ norm ];
		}
		if ( structKeyExists( variables.fiatCurrencies, norm ) ) {
			return variables.fiatCurrencies[ norm ];
		}
		throw( type = "Paymos.ValidationError", message = "Unsupported Paymos currency." );
	}

	/**
	 * Validates and normalizes a supported Paymos invoice currency code to uppercase.
	 */
	public string function normalizeCurrency( required any currency ) {
		getCurrencyDecimals( arguments.currency );
		return uCase( trim( javaCast( "string", arguments.currency ) ) );
	}

	/**
	 * Validates a positive canonical decimal invoice amount against the currency minor-unit limit.
	 */
	public string function validateInvoiceAmount( required any rawAmount, required any currency ) {
		var maxDecimals = getCurrencyDecimals( arguments.currency );
		if ( isNull( arguments.rawAmount ) || !isSimpleValue( arguments.rawAmount ) ) {
			throw( type = "Paymos.ValidationError", message = "Invoice amount is required." );
		}
		var raw = javaCast( "string", arguments.rawAmount );
		if ( hasControlChar( raw ) || hasUnpairedSurrogate( raw ) ) {
			throw( type = "Paymos.ValidationError", message = "Invoice amount must not contain control characters or unpaired surrogates." );
		}
		var trimmed = trim( raw );
		if ( !len( trimmed ) ) {
			throw( type = "Paymos.ValidationError", message = "Invoice amount is required." );
		}
		if ( !variables.strictDecimalPattern.matcher( javaCast( "string", trimmed ) ).matches() ) {
			throw(
				type = "Paymos.ValidationError",
				message = "Amount must be a canonical positive decimal number without leading zeros (for example 10.00)."
			);
		}
		var dotIdx = find( ".", trimmed );
		var decimals = dotIdx > 0 ? len( trimmed ) - dotIdx : 0;
		if ( decimals > maxDecimals ) {
			throw(
				type = "Paymos.ValidationError",
				message = "Currency " & uCase( trim( arguments.currency ) ) & " supports at most " & maxDecimals & " decimal places."
			);
		}
		var bd = createObject( "java", "java.math.BigDecimal" ).init( javaCast( "string", trimmed ) );
		if ( bd.signum() <= 0 ) {
			throw( type = "Paymos.ValidationError", message = "Invoice amount must be greater than zero." );
		}
		return trimmed;
	}

	/**
	 * Returns exact maximum withdrawal decimal precision for a supported Paymos crypto asset
	 * (6 for USDT, USDC, XAUT; 18 for USD1, DAI).
	 */
	public numeric function getWithdrawalDecimals( required any currency ) {
		if ( isNull( arguments.currency ) || !isSimpleValue( arguments.currency ) ) {
			throw( type = "Paymos.ValidationError", message = "Withdrawal currency code is required." );
		}
		var raw = javaCast( "string", arguments.currency );
		if ( hasControlChar( raw ) || hasUnpairedSurrogate( raw ) ) {
			throw( type = "Paymos.ValidationError", message = "Currency code must not contain control characters or unpaired surrogates." );
		}
		var norm = uCase( trim( raw ) );
		if ( !len( norm ) || !structKeyExists( variables.cryptoWithdrawalDecimals, norm ) ) {
			throw( type = "Paymos.ValidationError", message = "Withdrawal currency must be one of the 5 supported Paymos crypto assets (USDT, USDC, USD1, DAI, or XAUT)." );
		}
		return variables.cryptoWithdrawalDecimals[ norm ];
	}

	/**
	 * Validates a positive canonical decimal withdrawal amount against full token decimal precision
	 * (up to 6dp for USDT/USDC/XAUT, up to 18dp for USD1/DAI).
	 */
	public string function validateWithdrawalAmount( required any rawAmount, required any currency ) {
		var maxDecimals = getWithdrawalDecimals( arguments.currency );
		if ( isNull( arguments.rawAmount ) || !isSimpleValue( arguments.rawAmount ) ) {
			throw( type = "Paymos.ValidationError", message = "Withdrawal amount is required." );
		}
		var raw = javaCast( "string", arguments.rawAmount );
		if ( hasControlChar( raw ) || hasUnpairedSurrogate( raw ) ) {
			throw( type = "Paymos.ValidationError", message = "Withdrawal amount must not contain control characters or unpaired surrogates." );
		}
		var trimmed = trim( raw );
		if ( !len( trimmed ) ) {
			throw( type = "Paymos.ValidationError", message = "Withdrawal amount is required." );
		}
		if ( !variables.strictDecimalPattern.matcher( javaCast( "string", trimmed ) ).matches() ) {
			throw(
				type = "Paymos.ValidationError",
				message = "Withdrawal amount must be a canonical positive decimal number without leading zeros (for example 10.123456)."
			);
		}
		var dotIdx = find( ".", trimmed );
		var decimals = dotIdx > 0 ? len( trimmed ) - dotIdx : 0;
		if ( decimals > maxDecimals ) {
			throw(
				type = "Paymos.ValidationError",
				message = "Withdrawal currency " & uCase( trim( javaCast( "string", arguments.currency ) ) ) & " supports at most " & maxDecimals & " decimal places."
			);
		}
		var bd = createObject( "java", "java.math.BigDecimal" ).init( javaCast( "string", trimmed ) );
		if ( bd.signum() <= 0 ) {
			throw( type = "Paymos.ValidationError", message = "Withdrawal amount must be greater than zero." );
		}
		return trimmed;
	}

	/**
	 * Validates and formats an invoice amount with exact minor-unit padding (e.g. "47.00 USD", "1000 JPY", "0.250000 XAUT").
	 */
	public string function formatInvoiceAmount( required any rawAmount, required any currency ) {
		var validAmount = validateInvoiceAmount( arguments.rawAmount, arguments.currency );
		var decimals = getCurrencyDecimals( arguments.currency );
		var normalizedCurrency = uCase( trim( javaCast( "string", arguments.currency ) ) );
		var bd = createObject( "java", "java.math.BigDecimal" ).init( javaCast( "string", validAmount ) );
		var scaled = bd.setScale( javaCast( "int", decimals ), variables.jRoundingUnnecessary );
		return scaled.toPlainString() & " " & normalizedCurrency;
	}

	public boolean function isInvoiceDepositNetwork( required any network ) {
		if ( !isCleanToken( arguments.network ) ) {
			return false;
		}
		return structKeyExists( variables.invoiceNetworkSet, uCase( trim( arguments.network ) ) );
	}

	public boolean function isPaymentChannelNetwork( required any network ) {
		if ( !isCleanToken( arguments.network ) ) {
			return false;
		}
		return structKeyExists( variables.channelNetworkSet, uCase( trim( arguments.network ) ) );
	}

	public boolean function isWithdrawalNetwork( required any network ) {
		if ( !isCleanToken( arguments.network ) ) {
			return false;
		}
		return structKeyExists( variables.withdrawalNetworkSet, uCase( trim( arguments.network ) ) );
	}

	public boolean function isDepositOnlyNetwork( required any network ) {
		if ( !isCleanToken( arguments.network ) ) {
			return false;
		}
		return structKeyExists( variables.depositOnlyNetworkSet, uCase( trim( arguments.network ) ) );
	}

	public boolean function isInvoiceStatus( required any status ) {
		return !structIsEmpty( parseInvoiceStatus( arguments.status ) );
	}

	/**
	 * Parses a canonical Paymos InvoiceStatus wire value. Returns status struct or empty struct if unknown.
	 */
	public struct function parseInvoiceStatus( required any status ) {
		if ( !isCleanToken( arguments.status ) ) {
			return {};
		}
		var norm = lCase( trim( javaCast( "string", arguments.status ) ) );
		if ( !len( norm ) || !structKeyExists( variables.invoiceStatusMap, norm ) ) {
			return {};
		}
		return duplicate( variables.invoiceStatusMap[ norm ] );
	}

	/**
	 * Exact case-sensitive check against the 18 canonical Paymos webhook event types.
	 */
	public boolean function isWebhookEventType( required any eventType ) {
		if ( !isCleanToken( arguments.eventType ) ) {
			return false;
		}
		var trimmed = trim( javaCast( "string", arguments.eventType ) );
		if ( !structKeyExists( variables.webhookEventSet, trimmed ) ) {
			return false;
		}
		// Ensure exact lowercase match (CFML struct keys are case-insensitive)
		return compare( variables.webhookEventSet[ trimmed ], trimmed ) == 0;
	}

	/**
	 * Maps an HTTP status code to its canonical Paymos contract error category, or empty string if unmapped.
	 */
	public string function httpErrorCategory( required numeric httpStatus ) {
		var key = javaCast( "string", int( arguments.httpStatus ) );
		if ( structKeyExists( variables.httpErrorCategories, key ) ) {
			return variables.httpErrorCategories[ key ];
		}
		return "";
	}

	private struct function buildExactSet( required array items ) {
		var set = structNew( "ordered" );
		for ( var item in arguments.items ) {
			set[ item ] = item;
		}
		return set;
	}

	private boolean function isCleanToken( required any value ) {
		if ( isNull( arguments.value ) || !isSimpleValue( arguments.value ) ) {
			return false;
		}
		var s = javaCast( "string", arguments.value );
		return !hasControlChar( s ) && !hasUnpairedSurrogate( s );
	}

	private boolean function hasControlChar( required string s ) {
		var jStr = javaCast( "string", arguments.s );
		var n = jStr.length();
		for ( var i = 0; i < n; i++ ) {
			var code = asc( jStr.substring( javaCast( "int", i ), javaCast( "int", i + 1 ) ) );
			if ( code <= 31 || ( code >= 127 && code <= 159 ) || code == 8232 || code == 8233 ) {
				return true;
			}
		}
		return false;
	}

	private boolean function hasUnpairedSurrogate( required string s ) {
		var jStr = javaCast( "string", arguments.s );
		var n = jStr.length();
		var i = 0;
		while ( i < n ) {
			var code = asc( jStr.substring( javaCast( "int", i ), javaCast( "int", i + 1 ) ) );
			if ( code >= 55296 && code <= 56319 ) {
				if ( i + 1 >= n ) {
					return true;
				}
				var lowCode = asc( jStr.substring( javaCast( "int", i + 1 ), javaCast( "int", i + 2 ) ) );
				if ( lowCode < 56320 || lowCode > 57343 ) {
					return true;
				}
				i += 2;
			} else if ( code >= 56320 && code <= 57343 ) {
				return true;
			} else {
				i += 1;
			}
		}
		return false;
	}

}
