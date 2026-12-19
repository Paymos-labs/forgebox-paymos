/**
 * Hardened zero-dependency JVM java.net.http.HttpClient client for the Paymos Merchant API v1.
 *
 * Security & wire invariants:
 *   - Locked strictly to https://api.paymos.io (Production & Sandbox share this single origin;
 *     environment is selected solely by API key prefix pk_live_* or rk_live_* vs pk_test_* or rk_test_*).
 *   - Redirect.NEVER (3xx redirects fail closed).
 *   - TLS 1.2+ with explicit HTTPS endpoint identification.
 *   - Bounded streaming response reads (enforces maxResponseBytes on InputStream before decoding).
 *   - Anonymous GET /v1/time sends ZERO Authorization or X-Request-Timestamp headers and strictly
 *     validates {"server_time": <int64>} within [1577836800, 4102444800].
 *   - Key-scope enforcement: refuses pk_* on /v1/balances and /v1/withdrawals; refuses rk_* on
 *     /v1/invoices, /v1/payment-channels, and /v1/refunds.
 *   - All API and transport errors are fail-closed and secret-redacted via ProblemDetails.
 */
component output="false" {

	this.TIME_PATH                  = "/v1/time";
	this.MIN_SERVER_TIME_SECONDS    = 1577836800;
	this.MAX_SERVER_TIME_SECONDS    = 4102444800;
	this.TIME_MAX_RESPONSE_BYTES    = 16384;
	this.DEFAULT_MAX_RESPONSE_BYTES = 4194304;
	this.MAX_ALLOWED_RESPONSE_BYTES = 16777216;
	this.MAX_TIMEOUT_SECONDS        = 60;
	this.MAX_ALLOWED_RETRIES        = 10;
	this.MAX_RETRY_DELAY_MS         = 60000;
	this.MAX_PRODUCT_QUANTITY       = 2147483647;

	public any function init(
		string apiKey = "",
		string apiSecret = "",
		numeric timeoutSeconds = 30,
		numeric maxRetries = 2,
		numeric baseDelayMs = 150,
		numeric maxResponseBytes = 4194304,
		string userAgent = "",
		string baseUrl = "https://api.paymos.io",
		boolean allowLoopbackHttp = false,
		any catalog = "",
		any problemDetails = "",
		any checkoutUrl = "",
		any signer = ""
	) {
		variables.catalog = isObject( arguments.catalog ) ? arguments.catalog : new PaymosCatalog();
		variables.problemDetails = isObject( arguments.problemDetails ) ? arguments.problemDetails : new ProblemDetails( variables.catalog );
		variables.checkoutUrl = isObject( arguments.checkoutUrl ) ? arguments.checkoutUrl : new CheckoutUrl( variables.catalog, variables.problemDetails );
		variables.signer = isObject( arguments.signer ) ? arguments.signer : new PaymosSigner( variables.catalog, variables.problemDetails, variables.checkoutUrl );

		variables.jHttpClient = createObject( "java", "java.net.http.HttpClient" );
		variables.jHttpRequest = createObject( "java", "java.net.http.HttpRequest" );
		variables.jRedirect = createObject( "java", "java.net.http.HttpClient$Redirect" );
		variables.jBodyPublishers = createObject( "java", "java.net.http.HttpRequest$BodyPublishers" );
		variables.jBodyHandlers = createObject( "java", "java.net.http.HttpResponse$BodyHandlers" );
		variables.jSSLParameters = createObject( "java", "javax.net.ssl.SSLParameters" );
		variables.jDuration = createObject( "java", "java.time.Duration" );
		variables.jInstant = createObject( "java", "java.time.Instant" );
		variables.jURI = createObject( "java", "java.net.URI" );
		variables.jStandardCharsets = createObject( "java", "java.nio.charset.StandardCharsets" );
		variables.jCodingErrorAction = createObject( "java", "java.nio.charset.CodingErrorAction" );
		variables.jByteBuffer = createObject( "java", "java.nio.ByteBuffer" );
		variables.jByteType = createObject( "java", "java.lang.Byte" ).TYPE;
		variables.jClass = createObject( "java", "java.lang.Class" );
		variables.jStringClass = variables.jClass.forName( "java.lang.String" );
		variables.jObjectClass = variables.jClass.forName( "java.lang.Object" );
		variables.jClassClass = variables.jClass.forName( "java.lang.Class" );
		variables.jReflectArray = createObject( "java", "java.lang.reflect.Array" );
		variables.jThread = createObject( "java", "java.lang.Thread" );
		variables.jLong = createObject( "java", "java.lang.Long" );
		variables.jSystem = createObject( "java", "java.lang.System" );
		variables.jBigInteger = createObject( "java", "java.math.BigInteger" );
		variables.jPattern = createObject( "java", "java.util.regex.Pattern" );
		variables.productAmountPattern = variables.jPattern.compile( "\A(?:0|[1-9]\d{0,19})(?:\.\d{1,18})?\z" );

		// Cache exported public java.net.http interface Method handles so invocation succeeds
		// cleanly across Lucee 5.3+/6, BoxLang 1+, and Adobe CF 2021+ on Java 11/17/21 without --add-opens.
		var cClientBuilder = variables.jClass.forName( "java.net.http.HttpClient$Builder" );
		var cClient = variables.jClass.forName( "java.net.http.HttpClient" );
		var cRedirect = variables.jClass.forName( "java.net.http.HttpClient$Redirect" );
		var cDuration = variables.jClass.forName( "java.time.Duration" );
		var cSSLParams = variables.jClass.forName( "javax.net.ssl.SSLParameters" );
		var cReqBuilder = variables.jClass.forName( "java.net.http.HttpRequest$Builder" );
		var cReq = variables.jClass.forName( "java.net.http.HttpRequest" );
		var cBodyPub = variables.jClass.forName( "java.net.http.HttpRequest$BodyPublisher" );
		var cBodyHandler = variables.jClass.forName( "java.net.http.HttpResponse$BodyHandler" );
		var cResp = variables.jClass.forName( "java.net.http.HttpResponse" );
		var cHeaders = variables.jClass.forName( "java.net.http.HttpHeaders" );
		var cInputStream = variables.jClass.forName( "java.io.InputStream" );
		var cByteArray = variables.jClass.forName( "[B" );

		variables.mBuilderFollowRedirects = cClientBuilder.getMethod( "followRedirects", makeClassArray( [ cRedirect ] ) );
		variables.mBuilderConnectTimeout = cClientBuilder.getMethod( "connectTimeout", makeClassArray( [ cDuration ] ) );
		variables.mBuilderSslParameters = cClientBuilder.getMethod( "sslParameters", makeClassArray( [ cSSLParams ] ) );
		variables.mBuilderBuild = cClientBuilder.getMethod( "build", makeClassArray( [] ) );
		variables.mClientSend = cClient.getMethod( "send", makeClassArray( [ cReq, cBodyHandler ] ) );
		variables.mReqTimeout = cReqBuilder.getMethod( "timeout", makeClassArray( [ cDuration ] ) );
		variables.mReqHeader = cReqBuilder.getMethod( "header", makeClassArray( [ variables.jStringClass, variables.jStringClass ] ) );
		variables.mReqMethod = cReqBuilder.getMethod( "method", makeClassArray( [ variables.jStringClass, cBodyPub ] ) );
		variables.mReqBuild = cReqBuilder.getMethod( "build", makeClassArray( [] ) );
		variables.mRespStatusCode = cResp.getMethod( "statusCode", makeClassArray( [] ) );
		variables.mRespHeaders = cResp.getMethod( "headers", makeClassArray( [] ) );
		variables.mRespBody = cResp.getMethod( "body", makeClassArray( [] ) );
		variables.mHeadersFirstValue = cHeaders.getMethod( "firstValue", makeClassArray( [ variables.jStringClass ] ) );
		variables.mInputStreamRead = cInputStream.getMethod( "read", makeClassArray( [ cByteArray ] ) );
		variables.mInputStreamClose = cInputStream.getMethod( "close", makeClassArray( [] ) );

		// Lock base URL strictly to https://api.paymos.io (loopback permitted only when allowLoopbackHttp=true)
		variables.baseUrl = variables.checkoutUrl.validateApiOrigin( arguments.baseUrl, arguments.allowLoopbackHttp );

		var tSec = int( arguments.timeoutSeconds );
		if ( tSec < 1 || tSec > this.MAX_TIMEOUT_SECONDS ) {
			throw( type = "Paymos.ConfigurationError", message = "timeoutSeconds must be between 1 and " & this.MAX_TIMEOUT_SECONDS & "." );
		}
		var retries = int( arguments.maxRetries );
		if ( retries < 0 || retries > this.MAX_ALLOWED_RETRIES ) {
			throw( type = "Paymos.ConfigurationError", message = "maxRetries must be between 0 and " & this.MAX_ALLOWED_RETRIES & "." );
		}
		var delayMs = int( arguments.baseDelayMs );
		if ( delayMs < 0 || delayMs > this.MAX_RETRY_DELAY_MS ) {
			throw( type = "Paymos.ConfigurationError", message = "baseDelayMs must be between 0 and " & this.MAX_RETRY_DELAY_MS & "." );
		}
		var maxBytes = int( arguments.maxResponseBytes );
		if ( maxBytes < 64 || maxBytes > this.MAX_ALLOWED_RESPONSE_BYTES ) {
			throw( type = "Paymos.ConfigurationError", message = "maxResponseBytes must be between 64 and " & this.MAX_ALLOWED_RESPONSE_BYTES & "." );
		}

		var ua = len( arguments.userAgent ) ? arguments.userAgent : variables.catalog.USER_AGENT;
		if ( len( ua ) > 256 || variables.problemDetails.containsControlChar( ua ) || variables.problemDetails.containsUnpairedSurrogate( ua ) ) {
			throw( type = "Paymos.ConfigurationError", message = "userAgent must be 1..256 characters without control characters." );
		}

		variables.apiKey = "";
		variables.apiSecret = "";
		variables.keyRole = "";
		variables.keyEnvironment = "";
		if ( len( arguments.apiKey ) || len( arguments.apiSecret ) ) {
			if ( !len( arguments.apiKey ) || !len( arguments.apiSecret ) ) {
				throw( type = "Paymos.ConfigurationError", message = "Both apiKey and apiSecret must be provided together." );
			}
			var meta = variables.signer.validateCredentialPair( arguments.apiKey, arguments.apiSecret );
			variables.apiKey = javaCast( "string", arguments.apiKey );
			variables.apiSecret = javaCast( "string", arguments.apiSecret );
			variables.keyRole = meta[ "role" ];
			variables.keyEnvironment = meta[ "environment" ];
		}

		variables.timeoutSeconds = tSec;
		variables.maxRetries = retries;
		variables.baseDelayMs = delayMs;
		variables.maxResponseBytes = maxBytes;
		variables.userAgent = ua;
		variables.rejectedRefundFields = {
			"amount"              : true,
			"currency"            : true,
			"network"             : true,
			"destination_address" : true,
			"address"             : true,
			"parts"               : true
		};
		variables.allowedInvoiceFields = {
			"project_id"           : true,
			"amount"               : true,
			"currency"             : true,
			"network"              : true,
			"external_order_id"    : true,
			"customer_fee_percent" : true,
			"client_id"            : true,
			"products"             : true
		};
		variables.allowedWithdrawalFields = {
			"destination_address" : true,
			"currency"            : true,
			"network"             : true,
			"amount"              : true,
			"external_order_id"   : true
		};
		variables.allowedPaymentChannelFields = {
			"project_id"  : true,
			"external_id" : true
		};
		variables.allowedRefundFields = {
			"invoice_id"        : true,
			"mode"              : true,
			"external_order_id" : true
		};

		// Build hardened JVM HttpClient: Redirect.NEVER + TLS 1.2+ + HTTPS hostname verification
		var sslParams = variables.jSSLParameters.init();
		var protocols = variables.jReflectArray.newInstance( variables.jStringClass, javaCast( "int", 2 ) );
		variables.jReflectArray.set( protocols, javaCast( "int", 0 ), javaCast( "string", "TLSv1.3" ) );
		variables.jReflectArray.set( protocols, javaCast( "int", 1 ), javaCast( "string", "TLSv1.2" ) );
		sslParams.setProtocols( protocols );
		sslParams.setEndpointIdentificationAlgorithm( "HTTPS" );

		var clientBuilder = variables.jHttpClient.newBuilder();
		variables.mBuilderFollowRedirects.invoke( clientBuilder, makeObjectArray( [ variables.jRedirect.NEVER ] ) );
		variables.mBuilderConnectTimeout.invoke( clientBuilder, makeObjectArray( [ variables.jDuration.ofSeconds( javaCast( "long", tSec ) ) ] ) );
		variables.mBuilderSslParameters.invoke( clientBuilder, makeObjectArray( [ sslParams ] ) );
		variables.httpClient = variables.mBuilderBuild.invoke( clientBuilder, makeObjectArray( [] ) );

		return this;
	}

	public string function getBaseUrl() {
		return variables.baseUrl;
	}

	public string function getKeyRole() {
		return variables.keyRole;
	}

	public string function getKeyEnvironment() {
		return variables.keyEnvironment;
	}

	public boolean function isSandbox() {
		return compare( variables.keyEnvironment, "sandbox" ) == 0;
	}

	/**
	 * Safe non-sensitive summary suitable for logs (never reveals apiSecret or full apiKey).
	 */
	public string function getSafeSummary() {
		var masked = len( variables.apiKey ) ? variables.problemDetails.maskKey( variables.apiKey ) : "(anonymous)";
		return "PaymosClient[baseUrl=" & variables.baseUrl
			& ", key=" & masked
			& ", role=" & ( len( variables.keyRole ) ? variables.keyRole : "none" )
			& ", env=" & ( len( variables.keyEnvironment ) ? variables.keyEnvironment : "none" ) & "]";
	}

	// =========================================================================
	// System Time (Anonymous GET /v1/time — ZERO auth headers)
	// =========================================================================

	/**
	 * Calls unsigned GET /v1/time with ZERO Authorization or X-Request-Timestamp headers and
	 * strictly validates {"server_time": <int64>} within [1577836800, 4102444800].
	 */
	public struct function getServerTime() {
		var resp = executeRequest(
			method          = "GET",
			path            = this.TIME_PATH,
			authenticated   = false,
			maxBodyCap      = min( variables.maxResponseBytes, this.TIME_MAX_RESPONSE_BYTES )
		);
		var localTime = variables.jInstant.now().getEpochSecond();
		return parseServerTimeBody( resp.rawBody, localTime );
	}

	/**
	 * Strictly parses and validates a GET /v1/time JSON payload ({"server_time": <int64>}).
	 */
	public struct function parseServerTimeBody( required string rawBody, numeric localTimeSeconds = 0 ) {
		var trimmed = trim( arguments.rawBody );
		if ( !len( trimmed ) ) {
			throw( type = "Paymos.TransportError", message = "Paymos /v1/time returned an empty response body." );
		}
		if ( compare( left( trimmed, 1 ), "{" ) != 0 || compare( right( trimmed, 1 ), "}" ) != 0 ) {
			throw( type = "Paymos.TransportError", message = "Paymos /v1/time returned invalid JSON." );
		}
		var parsed = {};
		try {
			parsed = deserializeJSON( trimmed );
		} catch ( any ex ) {
			throw( type = "Paymos.TransportError", message = "Paymos /v1/time returned invalid JSON." );
		}
		if ( !isStruct( parsed ) || !structKeyExists( parsed, "server_time" ) || isNull( parsed[ "server_time" ] ) ) {
			throw( type = "Paymos.TransportError", message = "Paymos /v1/time response is missing integer field server_time." );
		}
		var st = extractStrictLong( parsed[ "server_time" ] );
		if ( !st.ok ) {
			throw( type = "Paymos.TransportError", message = "Paymos /v1/time response is missing integer field server_time." );
		}
		if ( st.value < this.MIN_SERVER_TIME_SECONDS || st.value > this.MAX_SERVER_TIME_SECONDS ) {
			throw( type = "Paymos.TransportError", message = "Paymos /v1/time returned an out-of-bounds server_time value." );
		}
		var localTs = arguments.localTimeSeconds > 0 ? arguments.localTimeSeconds : variables.jInstant.now().getEpochSecond();
		var out = structNew( "ordered" );
		out[ "server_time" ] = st.value;
		out[ "local_time" ] = localTs;
		out[ "skew_seconds" ] = st.value - localTs;
		return out;
	}

	// =========================================================================
	// Invoices (Payment key pk_*)
	// =========================================================================

	/**
	 * POST /v1/invoices — creates a hosted or host-to-host Paymos invoice (requires pk_* key).
	 * Strictly allowlists the exact 8 CreateInvoiceRequest fields.
	 */
	public struct function createInvoice( required struct params, string idempotencyKey = "" ) {
		requireKeyScope( "payment", "POST /v1/invoices" );
		enforceAllowedFields( arguments.params, variables.allowedInvoiceFields, "POST /v1/invoices" );

		var projectId = validatePrefixedResourceId( arguments.params, "project_id", "prj_" );
		if ( !structKeyExists( arguments.params, "currency" ) || isNull( arguments.params[ "currency" ] ) || !isSimpleValue( arguments.params[ "currency" ] ) ) {
			throw( type = "Paymos.ValidationError", message = "currency is required." );
		}
		var currency = variables.catalog.normalizeCurrency( arguments.params[ "currency" ] );
		if ( !structKeyExists( arguments.params, "amount" ) || isNull( arguments.params[ "amount" ] ) || !isSimpleValue( arguments.params[ "amount" ] ) ) {
			throw( type = "Paymos.ValidationError", message = "amount is required." );
		}
		var amount = variables.catalog.validateInvoiceAmount( arguments.params[ "amount" ], currency );
		var externalOrderId = validateTrimmedText(
			structKeyExists( arguments.params, "external_order_id" ) ? arguments.params[ "external_order_id" ] : "",
			"external_order_id",
			1,
			128
		);
		if ( len( externalOrderId ) >= 4 && compareNoCase( left( externalOrderId, 4 ), "wgt_" ) == 0 ) {
			throw( type = "Paymos.ValidationError", message = "external_order_id must not start with reserved prefix 'wgt_'." );
		}

		var payload = structNew( "ordered" );
		payload[ "project_id" ] = projectId;
		payload[ "amount" ] = amount;
		payload[ "currency" ] = currency;
		payload[ "external_order_id" ] = externalOrderId;

		if ( structKeyExists( arguments.params, "network" ) && !isNull( arguments.params[ "network" ] ) ) {
			if ( !isSimpleValue( arguments.params[ "network" ] ) ) {
				throw( type = "Paymos.ValidationError", message = "network must be a string." );
			}
			var rawNet = trim( javaCast( "string", arguments.params[ "network" ] ) );
			if ( len( rawNet ) ) {
				if ( variables.catalog.isFiatCurrency( currency ) ) {
					throw( type = "Paymos.ValidationError", message = "network cannot be specified when currency is a fiat currency." );
				}
				var net = uCase( rawNet );
				if ( !variables.catalog.isInvoiceDepositNetwork( net ) ) {
					throw( type = "Paymos.ValidationError", message = "network must be one of the 13 supported Paymos deposit networks." );
				}
				payload[ "network" ] = net;
			}
		}

		if ( structKeyExists( arguments.params, "customer_fee_percent" ) && !isNull( arguments.params[ "customer_fee_percent" ] ) ) {
			var fee = extractStrictLong( arguments.params[ "customer_fee_percent" ] );
			if ( !fee.ok || fee.value < 0 || fee.value > 100 ) {
				throw( type = "Paymos.ValidationError", message = "customer_fee_percent must be an integer between 0 and 100." );
			}
			payload[ "customer_fee_percent" ] = javaCast( "int", fee.value );
		}

		if ( structKeyExists( arguments.params, "client_id" ) && !isNull( arguments.params[ "client_id" ] ) ) {
			if ( !isSimpleValue( arguments.params[ "client_id" ] ) ) {
				throw( type = "Paymos.ValidationError", message = "client_id must be a string." );
			}
			if ( len( trim( javaCast( "string", arguments.params[ "client_id" ] ) ) ) ) {
				payload[ "client_id" ] = validateTrimmedText( arguments.params[ "client_id" ], "client_id", 1, 200 );
			}
		}

		if ( structKeyExists( arguments.params, "products" ) && !isNull( arguments.params[ "products" ] ) ) {
			if ( !isArray( arguments.params[ "products" ] ) ) {
				throw( type = "Paymos.ValidationError", message = "products must be an array of 1..50 product items." );
			}
			var pLen = arrayLen( arguments.params[ "products" ] );
			if ( pLen < 1 || pLen > 50 ) {
				throw( type = "Paymos.ValidationError", message = "products must contain between 1 and 50 items." );
			}
			var cleanProducts = [];
			for ( var rawItem in arguments.params[ "products" ] ) {
				arrayAppend( cleanProducts, validateInvoiceProductItem( rawItem ) );
			}
			payload[ "products" ] = cleanProducts;
		}

		var res = executeJsonRequest(
			method         = "POST",
			path           = "/v1/invoices",
			body           = payload,
			idempotencyKey = arguments.idempotencyKey
		);
		return validateInvoiceResponseUrl( res );
	}

	/**
	 * GET /v1/invoices/{id} — retrieves a single invoice (requires pk_* key).
	 */
	public struct function getInvoice( required string invoiceId ) {
		requireKeyScope( "payment", "GET /v1/invoices/{id}" );
		var seg = variables.checkoutUrl.encodePathSegment( arguments.invoiceId, "invoice_id" );
		var res = executeJsonRequest( method = "GET", path = "/v1/invoices/" & seg );
		return validateInvoiceResponseUrl( res );
	}

	/**
	 * POST /v1/invoices/{id}/cancel — cancels an open invoice (requires pk_* key and non-empty reason 1..500 chars).
	 */
	public struct function cancelInvoice( required string invoiceId, required string reason, string idempotencyKey = "" ) {
		requireKeyScope( "payment", "POST /v1/invoices/{id}/cancel" );
		var seg = variables.checkoutUrl.encodePathSegment( arguments.invoiceId, "invoice_id" );
		var cleanReason = validateTrimmedText( arguments.reason, "reason", 1, 500 );
		var payload = structNew( "ordered" );
		payload[ "reason" ] = cleanReason;
		var res = executeJsonRequest(
			method         = "POST",
			path           = "/v1/invoices/" & seg & "/cancel",
			body           = payload,
			idempotencyKey = arguments.idempotencyKey
		);
		return validateInvoiceResponseUrl( res );
	}

	/**
	 * GET /v1/invoices — lists invoices using canonical RFC 3986 query filtering (requires pk_* key).
	 */
	public struct function listInvoices( struct query = {} ) {
		requireKeyScope( "payment", "GET /v1/invoices" );
		return executeJsonRequest( method = "GET", path = "/v1/invoices", query = arguments.query );
	}

	// =========================================================================
	// Balances & Withdrawals (Payout key rk_* ONLY — refuses pk_*)
	// =========================================================================

	/**
	 * GET /v1/balances — retrieves unified merchant balances as a top-level JSON array (requires rk_* key).
	 */
	public array function getBalances() {
		requireKeyScope( "payout", "GET /v1/balances" );
		var res = executeJsonRequest( method = "GET", path = "/v1/balances" );
		if ( !isArray( res ) ) {
			throw( type = "Paymos.TransportError", message = "GET /v1/balances response must be a top-level JSON array." );
		}
		return res;
	}

	/**
	 * POST /v1/withdrawals — initiates a merchant payout withdrawal across the 11 supported
	 * withdrawal networks with full token decimal precision (requires rk_* key; NEAR and SUI are deposit-only).
	 */
	public struct function createWithdrawal( required struct params, string idempotencyKey = "" ) {
		requireKeyScope( "payout", "POST /v1/withdrawals" );
		enforceAllowedFields( arguments.params, variables.allowedWithdrawalFields, "POST /v1/withdrawals" );

		var dest = validateTrimmedText(
			structKeyExists( arguments.params, "destination_address" ) ? arguments.params[ "destination_address" ] : "",
			"destination_address",
			1,
			256
		);
		if ( !structKeyExists( arguments.params, "currency" ) || isNull( arguments.params[ "currency" ] ) || !isSimpleValue( arguments.params[ "currency" ] ) ) {
			throw( type = "Paymos.ValidationError", message = "currency is required." );
		}
		var currency = uCase( trim( javaCast( "string", arguments.params[ "currency" ] ) ) );
		if ( !variables.catalog.isCryptoAsset( currency ) ) {
			throw( type = "Paymos.ValidationError", message = "currency must be one of the 5 supported Paymos crypto assets (USDT, USDC, USD1, DAI, or XAUT)." );
		}
		if ( !structKeyExists( arguments.params, "network" ) || isNull( arguments.params[ "network" ] ) || !isSimpleValue( arguments.params[ "network" ] ) ) {
			throw( type = "Paymos.ValidationError", message = "network is required." );
		}
		var network = uCase( trim( javaCast( "string", arguments.params[ "network" ] ) ) );
		if ( !variables.catalog.isWithdrawalNetwork( network ) ) {
			throw( type = "Paymos.ValidationError", message = "network must be one of the 11 supported Paymos withdrawal networks (NEAR and SUI are deposit-only)." );
		}
		if ( !structKeyExists( arguments.params, "amount" ) || isNull( arguments.params[ "amount" ] ) || !isSimpleValue( arguments.params[ "amount" ] ) ) {
			throw( type = "Paymos.ValidationError", message = "amount is required." );
		}
		var amount = variables.catalog.validateWithdrawalAmount( arguments.params[ "amount" ], currency );
		var externalOrderId = validateTrimmedText(
			structKeyExists( arguments.params, "external_order_id" ) ? arguments.params[ "external_order_id" ] : "",
			"external_order_id",
			1,
			200
		);

		var payload = structNew( "ordered" );
		payload[ "destination_address" ] = dest;
		payload[ "currency" ] = currency;
		payload[ "network" ] = network;
		payload[ "amount" ] = amount;
		payload[ "external_order_id" ] = externalOrderId;

		return executeJsonRequest(
			method         = "POST",
			path           = "/v1/withdrawals",
			body           = payload,
			idempotencyKey = arguments.idempotencyKey
		);
	}

	// =========================================================================
	// Payment Channels & Refunds (Payment key pk_*)
	// =========================================================================

	/**
	 * POST /v1/payment-channels — creates a reusable deposit Payment Channel (requires pk_* key).
	 * Strictly accepts only project_id and external_id per CreatePaymentChannelRequest.
	 */
	public struct function createPaymentChannel( required struct params, string idempotencyKey = "" ) {
		requireKeyScope( "payment", "POST /v1/payment-channels" );
		enforceAllowedFields( arguments.params, variables.allowedPaymentChannelFields, "POST /v1/payment-channels" );
		var projectId = validatePrefixedResourceId( arguments.params, "project_id", "prj_" );
		var externalId = validateTrimmedText(
			structKeyExists( arguments.params, "external_id" ) ? arguments.params[ "external_id" ] : "",
			"external_id",
			1,
			128
		);

		var payload = structNew( "ordered" );
		payload[ "project_id" ] = projectId;
		payload[ "external_id" ] = externalId;

		return executeJsonRequest(
			method         = "POST",
			path           = "/v1/payment-channels",
			body           = payload,
			idempotencyKey = arguments.idempotencyKey
		);
	}

	/**
	 * POST /v1/refunds — initiates a server-calculated full or overpayment refund (requires pk_* key).
	 * Rejects server-calculated override fields (amount, currency, network, destination_address, address, parts)
	 * and requires canonical inv_* invoice_id.
	 */
	public struct function createRefund( required struct params, string idempotencyKey = "" ) {
		requireKeyScope( "payment", "POST /v1/refunds" );
		for ( var key in arguments.params ) {
			if ( structKeyExists( variables.rejectedRefundFields, lCase( key ) ) ) {
				throw(
					type = "Paymos.ValidationError",
					message = "Refund field '" & lCase( key ) & "' is server-calculated and must not be supplied in POST /v1/refunds."
				);
			}
		}
		enforceAllowedFields( arguments.params, variables.allowedRefundFields, "POST /v1/refunds" );

		var invoiceId = validatePrefixedResourceId( arguments.params, "invoice_id", "inv_" );

		if ( !structKeyExists( arguments.params, "mode" ) || isNull( arguments.params[ "mode" ] ) || !isSimpleValue( arguments.params[ "mode" ] ) ) {
			throw( type = "Paymos.ValidationError", message = "Refund mode must be 'full' or 'overpayment'." );
		}
		var mode = javaCast( "string", arguments.params[ "mode" ] );
		if ( compare( mode, "full" ) != 0 && compare( mode, "overpayment" ) != 0 ) {
			throw( type = "Paymos.ValidationError", message = "Refund mode must be 'full' or 'overpayment'." );
		}
		var externalOrderId = validateTrimmedText(
			structKeyExists( arguments.params, "external_order_id" ) ? arguments.params[ "external_order_id" ] : "",
			"external_order_id",
			1,
			128
		);

		var payload = structNew( "ordered" );
		payload[ "invoice_id" ] = invoiceId;
		payload[ "mode" ] = mode;
		payload[ "external_order_id" ] = externalOrderId;

		return executeJsonRequest(
			method         = "POST",
			path           = "/v1/refunds",
			body           = payload,
			idempotencyKey = arguments.idempotencyKey
		);
	}

	// =========================================================================
	// Hardened HTTP Execution & Fail-Closed Error Mapping
	// =========================================================================

	private any function executeJsonRequest(
		required string method,
		required string path,
		struct query = {},
		any body = "",
		string idempotencyKey = "",
		boolean authenticated = true
	) {
		var resp = executeRequest(
			method         = arguments.method,
			path           = arguments.path,
			query          = arguments.query,
			body           = arguments.body,
			idempotencyKey = arguments.idempotencyKey,
			authenticated  = arguments.authenticated,
			maxBodyCap     = variables.maxResponseBytes
		);
		if ( !len( trim( resp.rawBody ) ) ) {
			return {};
		}
		try {
			return deserializeJSON( resp.rawBody );
		} catch ( any ex ) {
			throw( type = "Paymos.TransportError", message = "Paymos API returned malformed JSON." );
		}
	}

	private struct function executeRequest(
		required string method,
		required string path,
		struct query = {},
		any body = "",
		string idempotencyKey = "",
		boolean authenticated = true,
		required numeric maxBodyCap
	) {
		var upperMethod = uCase( trim( arguments.method ) );
		var cleanPath = variables.checkoutUrl.validateApiPath( arguments.path );
		var cleanQuery = variables.signer.buildQuery( arguments.query );

		var bodyJson = "";
		if ( isStruct( arguments.body ) || isArray( arguments.body ) ) {
			bodyJson = variables.problemDetails.encodeJson( arguments.body );
		} else if ( !isNull( arguments.body ) && isSimpleValue( arguments.body ) && len( arguments.body ) ) {
			bodyJson = javaCast( "string", arguments.body );
		}
		if ( len( bodyJson ) && variables.problemDetails.containsUnpairedSurrogate( bodyJson ) ) {
			throw( type = "Paymos.ValidationError", message = "Request body must not contain unpaired UTF-16 surrogates." );
		}
		var bodyBytes = len( bodyJson )
			? bodyJson.getBytes( variables.jStandardCharsets.UTF_8 )
			: javaCast( "string", "" ).getBytes( variables.jStandardCharsets.UTF_8 );

		if ( arguments.authenticated && ( !len( variables.apiKey ) || !len( variables.apiSecret ) ) ) {
			throw( type = "Paymos.ConfigurationError", message = "Authenticated Paymos API requests require configured apiKey and apiSecret." );
		}
		if ( len( arguments.idempotencyKey ) ) {
			if ( len( arguments.idempotencyKey ) > 128 || variables.problemDetails.containsControlChar( arguments.idempotencyKey ) ) {
				throw( type = "Paymos.ValidationError", message = "idempotencyKey must be 1..128 characters without control characters." );
			}
		}

		var secrets = activeSecrets();
		var targetUri = variables.jURI.create( javaCast( "string", variables.baseUrl & cleanPath & cleanQuery ) );
		var isSafeMethod = ( compare( upperMethod, "GET" ) == 0 || compare( upperMethod, "HEAD" ) == 0 || compare( upperMethod, "OPTIONS" ) == 0 );

		for ( var attempt = 0; attempt <= variables.maxRetries; attempt++ ) {
			var timeoutNanos = variables.jBigInteger.valueOf(
				variables.jDuration.ofSeconds( javaCast( "long", variables.timeoutSeconds ) ).toNanos()
			);
			var deadlineNanos = nowNanosBig().add( timeoutNanos );

			var reqBuilder = variables.jHttpRequest.newBuilder( targetUri );
			variables.mReqTimeout.invoke( reqBuilder, makeObjectArray( [ variables.jDuration.ofSeconds( javaCast( "long", variables.timeoutSeconds ) ) ] ) );
			variables.mReqHeader.invoke( reqBuilder, makeObjectArray( [ javaCast( "string", "Accept" ), javaCast( "string", "application/json" ) ] ) );
			variables.mReqHeader.invoke( reqBuilder, makeObjectArray( [ javaCast( "string", "User-Agent" ), javaCast( "string", variables.userAgent ) ] ) );

			if ( arguments.authenticated ) {
				var ts = variables.jInstant.now().getEpochSecond();
				var signed = variables.signer.signRequest(
					apiKey           = variables.apiKey,
					apiSecret        = variables.apiSecret,
					method           = upperMethod,
					path             = cleanPath,
					query            = cleanQuery,
					body             = bodyBytes,
					timestampSeconds = ts
				);
				variables.mReqHeader.invoke( reqBuilder, makeObjectArray( [ javaCast( "string", variables.catalog.AUTHORIZATION_HEADER ), javaCast( "string", signed[ "authorization" ] ) ] ) );
				variables.mReqHeader.invoke( reqBuilder, makeObjectArray( [ javaCast( "string", variables.catalog.REQUEST_TIMESTAMP_HEADER ), javaCast( "string", signed[ "timestamp" ] ) ] ) );
			}
			if ( arrayLen( bodyBytes ) > 0 ) {
				variables.mReqHeader.invoke( reqBuilder, makeObjectArray( [ javaCast( "string", "Content-Type" ), javaCast( "string", "application/json" ) ] ) );
			}
			if ( len( arguments.idempotencyKey ) ) {
				variables.mReqHeader.invoke( reqBuilder, makeObjectArray( [ javaCast( "string", variables.catalog.IDEMPOTENCY_KEY_HEADER ), javaCast( "string", arguments.idempotencyKey ) ] ) );
			}

			var publisher = arrayLen( bodyBytes ) > 0
				? variables.jBodyPublishers.ofByteArray( bodyBytes )
				: variables.jBodyPublishers.noBody();
			variables.mReqMethod.invoke( reqBuilder, makeObjectArray( [ javaCast( "string", upperMethod ), publisher ] ) );
			var httpReq = variables.mReqBuild.invoke( reqBuilder, makeObjectArray( [] ) );

			var status = 0;
			var rawBody = "";
			var retryAfterHeader = "";
			var transportFailed = false;
			var transportFailMessage = "Paymos API transport request failed.";

			try {
				var response = variables.mClientSend.invoke(
					variables.httpClient,
					makeObjectArray( [ httpReq, variables.jBodyHandlers.ofInputStream() ] )
				);
				status = variables.mRespStatusCode.invoke( response, makeObjectArray( [] ) );
				var respHeaders = variables.mRespHeaders.invoke( response, makeObjectArray( [] ) );
				var raOpt = variables.mHeadersFirstValue.invoke( respHeaders, makeObjectArray( [ javaCast( "string", "Retry-After" ) ] ) );
				if ( raOpt.isPresent() ) {
					retryAfterHeader = raOpt.get();
				}
				var respStream = variables.mRespBody.invoke( response, makeObjectArray( [] ) );
				rawBody = readBoundedUtf8Stream( respStream, arguments.maxBodyCap, deadlineNanos );
			} catch ( Paymos.PayloadTooLargeError tooBigEx ) {
				throw( type = "Paymos.TransportError", message = "Paymos API response exceeded maximum allowed size." );
			} catch ( Paymos.InvalidUtf8Error utf8Ex ) {
				throw( type = "Paymos.TransportError", message = "Paymos API response was not valid UTF-8." );
			} catch ( Paymos.TimeoutError timeoutEx ) {
				transportFailed = true;
				transportFailMessage = "Paymos API request timed out.";
			} catch ( any transportEx ) {
				transportFailed = true;
				transportFailMessage = classifyTransportException( transportEx );
			}

			if ( transportFailed ) {
				if ( attempt < variables.maxRetries && isSafeMethod ) {
					sleepWithBackoff( attempt, "" );
					continue;
				}
				throw(
					type = "Paymos.TransportError",
					message = variables.problemDetails.redactSecrets( transportFailMessage, secrets )
				);
			}

			// Fail closed on HTTP 3xx redirects
			if ( status >= 300 && status <= 399 ) {
				var redirectProblem = variables.problemDetails.localError(
					status = 502,
					code   = "bad_gateway",
					title  = "Unexpected Redirect",
					detail = "Paymos API client rejected an unexpected HTTP redirect."
				);
				throw(
					type      = "Paymos.TransportError",
					errorCode = "redirect_rejected",
					message   = "Paymos API client rejected HTTP redirect (" & status & ").",
					detail    = variables.problemDetails.toJson( redirectProblem )
				);
			}

			var shouldRetry = ( attempt < variables.maxRetries )
				&& ( ( compare( upperMethod, "POST" ) == 0 && status == 429 )
					|| ( isSafeMethod && ( status == 429 || ( status >= 500 && status <= 599 ) ) ) );
			if ( shouldRetry ) {
				sleepWithBackoff( attempt, retryAfterHeader );
				continue;
			}

			if ( status < 200 || status > 299 ) {
				var problem = variables.problemDetails.parseOrFallback( status, rawBody, secrets );
				var safeMsg = variables.problemDetails.redactSecrets(
					variables.problemDetails.toSafeSummary( problem ),
					secrets
				);
				throw(
					type      = "Paymos.ApiError",
					errorCode = structKeyExists( problem, "code" ) ? problem[ "code" ] : variables.problemDetails.defaultCodeForStatus( status ),
					message   = safeMsg,
					detail    = variables.problemDetails.toJson( problem )
				);
			}

			return { "status": status, "rawBody": rawBody };
		}

		throw( type = "Paymos.TransportError", message = "Paymos API request exhausted retries." );
	}

	private string function readBoundedUtf8Stream(
		required any inputStream,
		required numeric maxBytes,
		required any deadlineNanos
	) {
		if ( isPastDeadline( arguments.deadlineNanos ) ) {
			try {
				variables.mInputStreamClose.invoke( arguments.inputStream, makeObjectArray( [] ) );
			} catch ( any ignore ) {
			}
			throw( type = "Paymos.TimeoutError", message = "Paymos API request timed out." );
		}

		var baos = createObject( "java", "java.io.ByteArrayOutputStream" ).init();
		var buf = variables.jReflectArray.newInstance( variables.jByteType, javaCast( "int", 8192 ) );
		var total = 0;
		var cap = int( arguments.maxBytes );
		var doneFlag = createObject( "java", "java.util.concurrent.atomic.AtomicBoolean" ).init( javaCast( "boolean", false ) );
		var timedOutFlag = createObject( "java", "java.util.concurrent.atomic.AtomicBoolean" ).init( javaCast( "boolean", false ) );
		var emptyArgs = makeObjectArray( [] );
		var watchdogName = "paymos_deadline_" & createUUID();

		// Enforce total wall-clock deadline across body streaming (Slowloris defense)
		thread
			action="run"
			name="#watchdogName#"
			streamRef=arguments.inputStream
			deadlineRef=arguments.deadlineNanos
			doneRef=doneFlag
			timedOutRef=timedOutFlag
			closeMethod=variables.mInputStreamClose
			closeArgs=emptyArgs
		{
			while ( !attributes.doneRef.get() ) {
				if ( isPastDeadline( attributes.deadlineRef ) ) {
					attributes.timedOutRef.set( true );
					try {
						attributes.closeMethod.invoke( attributes.streamRef, attributes.closeArgs );
					} catch ( any ignoreClose ) {
					}
					break;
				}
				try {
					variables.jThread.sleep( javaCast( "long", 25 ) );
				} catch ( any ignoreSleep ) {
					break;
				}
			}
		}

		try {
			var readArgs = makeObjectArray( [ buf ] );
			while ( true ) {
				if ( timedOutFlag.get() || isPastDeadline( arguments.deadlineNanos ) ) {
					timedOutFlag.set( true );
					throw( type = "Paymos.TimeoutError", message = "Paymos API request timed out." );
				}
				var read = -1;
				try {
					read = variables.mInputStreamRead.invoke( arguments.inputStream, readArgs );
				} catch ( any readEx ) {
					if ( timedOutFlag.get() || isPastDeadline( arguments.deadlineNanos ) ) {
						throw( type = "Paymos.TimeoutError", message = "Paymos API request timed out." );
					}
					rethrow;
				}
				if ( read == -1 ) {
					if ( timedOutFlag.get() || isPastDeadline( arguments.deadlineNanos ) ) {
						throw( type = "Paymos.TimeoutError", message = "Paymos API request timed out." );
					}
					break;
				}
				if ( total > cap - read ) {
					throw( type = "Paymos.PayloadTooLargeError", message = "Response exceeded maximum size limit." );
				}
				baos.write( buf, javaCast( "int", 0 ), javaCast( "int", read ) );
				total += read;
			}
		} finally {
			doneFlag.set( true );
			try {
				variables.mInputStreamClose.invoke( arguments.inputStream, emptyArgs );
			} catch ( any ignore ) {
			}
		}
		try {
			return variables.jStandardCharsets.UTF_8
				.newDecoder()
				.onMalformedInput( variables.jCodingErrorAction.REPORT )
				.onUnmappableCharacter( variables.jCodingErrorAction.REPORT )
				.decode( variables.jByteBuffer.wrap( baos.toByteArray() ) )
				.toString();
		} catch ( any ex ) {
			throw( type = "Paymos.InvalidUtf8Error", message = "Response is not valid UTF-8." );
		}
	}

	private any function nowNanosBig() {
		return variables.jBigInteger.valueOf( variables.jSystem.nanoTime() );
	}

	private boolean function isPastDeadline( required any deadlineNanos ) {
		return nowNanosBig().subtract( arguments.deadlineNanos ).signum() >= 0;
	}

	/**
	 * Walks the full Throwable/InvocationTargetException cause chain without ever leaking raw messages.
	 */
	private string function classifyTransportException( required any ex ) {
		var tokens = [];
		if ( isStruct( arguments.ex ) && structKeyExists( arguments.ex, "type" ) && isSimpleValue( arguments.ex.type ) ) {
			arrayAppend( tokens, lCase( javaCast( "string", arguments.ex.type ) ) );
		}
		var cur = arguments.ex;
		if ( isStruct( arguments.ex ) && structKeyExists( arguments.ex, "RootCause" ) && isObject( arguments.ex.RootCause ) ) {
			appendCauseChainClassNames( arguments.ex.RootCause, tokens );
		}
		if ( isStruct( arguments.ex ) && structKeyExists( arguments.ex, "Cause" ) && isObject( arguments.ex.Cause ) ) {
			appendCauseChainClassNames( arguments.ex.Cause, tokens );
		}
		if ( isObject( cur ) ) {
			appendCauseChainClassNames( cur, tokens );
		}

		for ( var tok in tokens ) {
			if ( find( "timeout", tok ) > 0 ) {
				return "Paymos API request timed out.";
			}
		}
		for ( var tokSsl in tokens ) {
			if ( find( "ssl", tokSsl ) > 0 || find( "certificate", tokSsl ) > 0 || find( "certpath", tokSsl ) > 0 ) {
				return "Paymos API TLS handshake failed.";
			}
		}
		for ( var tokConn in tokens ) {
			if ( find( "connect", tokConn ) > 0 || find( "unknownhost", tokConn ) > 0 || find( "noroutetohost", tokConn ) > 0 ) {
				return "Unable to connect to Paymos API.";
			}
		}
		return "Paymos API transport request failed.";
	}

	private void function appendCauseChainClassNames( required any throwable, required array outTokens ) {
		var cur = arguments.throwable;
		var depth = 0;
		while ( !isNull( cur ) && isObject( cur ) && depth < 12 ) {
			depth++;
			try {
				var cls = lCase( javaCast( "string", cur.getClass().getName() ) );
				arrayAppend( arguments.outTokens, cls );
				var next = "";
				if ( find( "invocationtargetexception", cls ) > 0 ) {
					next = cur.getTargetException();
				} else {
					next = cur.getCause();
				}
				if ( isNull( next ) || !isObject( next ) || next.equals( cur ) ) {
					break;
				}
				cur = next;
			} catch ( any stopWalk ) {
				break;
			}
		}
	}

	private void function enforceAllowedFields( required struct params, required struct allowedMap, required string operation ) {
		for ( var k in arguments.params ) {
			if ( !structKeyExists( arguments.allowedMap, lCase( k ) ) ) {
				throw(
					type = "Paymos.ValidationError",
					message = "Unknown field '" & javaCast( "string", k ) & "' is not allowed in " & arguments.operation & "."
				);
			}
		}
	}

	private void function sleepWithBackoff( required numeric attempt, required string retryAfterHeader ) {
		var shift = min( int( arguments.attempt ), 10 );
		var backoff = min( this.MAX_RETRY_DELAY_MS, variables.baseDelayMs * bitSHLN( 1, shift ) );
		var retryAfterMs = parseRetryAfterMs( arguments.retryAfterHeader );
		var delay = min( this.MAX_RETRY_DELAY_MS, max( backoff, retryAfterMs ) );
		if ( delay > 0 ) {
			variables.jThread.sleep( javaCast( "long", delay ) );
		}
	}

	private numeric function parseRetryAfterMs( required string rawHeader ) {
		var trimmed = trim( arguments.rawHeader );
		if ( !len( trimmed ) ) {
			return 0;
		}
		for ( var i = 1; i <= len( trimmed ); i++ ) {
			var c = asc( mid( trimmed, i, 1 ) );
			if ( c < 48 || c > 57 ) {
				return 0;
			}
		}
		if ( len( trimmed ) > 5 ) {
			return this.MAX_RETRY_DELAY_MS;
		}
		return min( this.MAX_RETRY_DELAY_MS, val( trimmed ) * 1000 );
	}

	private void function requireKeyScope( required string expectedRole, required string operation ) {
		if ( !len( variables.apiKey ) || !len( variables.apiSecret ) ) {
			throw( type = "Paymos.ConfigurationError", message = arguments.operation & " requires configured Paymos credentials." );
		}
		if ( compare( variables.keyRole, arguments.expectedRole ) != 0 ) {
			var hint = ( compare( arguments.expectedRole, "payment" ) == 0 )
				? "pk_live_* / pk_test_*"
				: "rk_live_* / rk_test_*";
			throw(
				type = "Paymos.PermissionError",
				message = arguments.operation & " requires a Paymos " & arguments.expectedRole & " key (" & hint & ")."
			);
		}
	}

	private array function activeSecrets() {
		var list = [];
		if ( len( variables.apiSecret ) ) {
			arrayAppend( list, variables.apiSecret );
		}
		if ( len( variables.apiKey ) ) {
			arrayAppend( list, variables.apiKey );
		}
		return list;
	}

	private struct function validateInvoiceResponseUrl( required any result ) {
		if ( isStruct( arguments.result )
			&& structKeyExists( arguments.result, "payment_url" )
			&& !isNull( arguments.result[ "payment_url" ] ) ) {
			if ( !isSimpleValue( arguments.result[ "payment_url" ] ) ) {
				throw(
					type = "Paymos.ValidationError",
					message = "Paymos API returned a non-string payment_url."
				);
			}
			if ( len( javaCast( "string", arguments.result[ "payment_url" ] ) )
				&& !variables.checkoutUrl.isValid( arguments.result[ "payment_url" ] ) ) {
				throw(
					type = "Paymos.ValidationError",
					message = "Paymos API returned a payment_url outside the allowlisted Hosted Checkout origins."
				);
			}
		}
		return arguments.result;
	}

	private struct function validateInvoiceProductItem( required any rawItem ) {
		if ( !isStruct( arguments.rawItem ) ) {
			throw( type = "Paymos.ValidationError", message = "Each product item must be a struct." );
		}
		var title = validateTrimmedText(
			structKeyExists( arguments.rawItem, "title" ) ? arguments.rawItem[ "title" ] : "",
			"product.title",
			1,
			200
		);
		if ( !structKeyExists( arguments.rawItem, "quantity" ) || isNull( arguments.rawItem[ "quantity" ] ) ) {
			throw( type = "Paymos.ValidationError", message = "product.quantity must be a positive integer (1..2147483647)." );
		}
		var qty = extractStrictLong( arguments.rawItem[ "quantity" ] );
		if ( !qty.ok || qty.value < 1 || qty.value > this.MAX_PRODUCT_QUANTITY ) {
			throw( type = "Paymos.ValidationError", message = "product.quantity must be a positive integer (1..2147483647)." );
		}
		if ( !structKeyExists( arguments.rawItem, "unit_amount" ) || isNull( arguments.rawItem[ "unit_amount" ] ) || !isSimpleValue( arguments.rawItem[ "unit_amount" ] ) ) {
			throw( type = "Paymos.ValidationError", message = "product.unit_amount is required." );
		}
		var unitAmount = javaCast( "string", arguments.rawItem[ "unit_amount" ] );
		if ( !variables.productAmountPattern.matcher( unitAmount ).matches() ) {
			throw( type = "Paymos.ValidationError", message = "product.unit_amount must be a canonical non-negative decimal string." );
		}

		var out = structNew( "ordered" );
		out[ "title" ] = title;
		out[ "quantity" ] = javaCast( "int", qty.value );
		out[ "unit_amount" ] = unitAmount;
		if ( structKeyExists( arguments.rawItem, "description" ) && !isNull( arguments.rawItem[ "description" ] ) ) {
			if ( !isSimpleValue( arguments.rawItem[ "description" ] ) ) {
				throw( type = "Paymos.ValidationError", message = "product.description must be a string." );
			}
			var desc = javaCast( "string", arguments.rawItem[ "description" ] );
			if ( len( desc ) > 2000 || variables.problemDetails.containsControlChar( desc ) || variables.problemDetails.containsUnpairedSurrogate( desc ) ) {
				throw( type = "Paymos.ValidationError", message = "product.description must be <= 2000 characters without control characters." );
			}
			out[ "description" ] = desc;
		}
		return out;
	}

	private string function validatePrefixedResourceId( required struct params, required string fieldName, required string prefix ) {
		if ( !structKeyExists( arguments.params, arguments.fieldName )
			|| isNull( arguments.params[ arguments.fieldName ] )
			|| !isSimpleValue( arguments.params[ arguments.fieldName ] ) ) {
			throw( type = "Paymos.ValidationError", message = arguments.fieldName & " must start with '" & arguments.prefix & "'." );
		}
		var raw = javaCast( "string", arguments.params[ arguments.fieldName ] );
		if ( len( raw ) <= len( arguments.prefix ) || compare( left( raw, len( arguments.prefix ) ), arguments.prefix ) != 0 ) {
			throw( type = "Paymos.ValidationError", message = arguments.fieldName & " must start with '" & arguments.prefix & "' followed by a valid identifier." );
		}
		variables.checkoutUrl.encodePathSegment( raw, arguments.fieldName );
		return raw;
	}

	private string function validateTrimmedText( required any value, required string fieldName, required numeric minLen, required numeric maxLen ) {
		if ( isNull( arguments.value ) || !isSimpleValue( arguments.value ) ) {
			throw( type = "Paymos.ValidationError", message = arguments.fieldName & " is required." );
		}
		var s = javaCast( "string", arguments.value );
		if ( variables.problemDetails.containsControlChar( s ) || variables.problemDetails.containsUnpairedSurrogate( s ) ) {
			throw( type = "Paymos.ValidationError", message = arguments.fieldName & " must not contain control characters or unpaired surrogates." );
		}
		var trimmed = trim( s );
		if ( len( trimmed ) < arguments.minLen || len( trimmed ) > arguments.maxLen ) {
			throw(
				type = "Paymos.ValidationError",
				message = arguments.fieldName & " must be " & arguments.minLen & ".." & arguments.maxLen & " characters."
			);
		}
		return trimmed;
	}

	private struct function extractStrictLong( required any value ) {
		if ( isNull( arguments.value ) || !isSimpleValue( arguments.value ) ) {
			return { "ok": false };
		}
		var cls = arguments.value.getClass().getName();
		if ( compare( cls, "java.lang.Boolean" ) == 0 || compare( cls, "java.lang.String" ) == 0 ) {
			return { "ok": false };
		}
		try {
			var bd = createObject( "java", "java.math.BigDecimal" ).init( javaCast( "string", arguments.value.toString() ) );
			return { "ok": true, "value": bd.longValueExact() };
		} catch ( any ex ) {
			return { "ok": false };
		}
	}

	private any function makeClassArray( required array items ) {
		var n = arrayLen( arguments.items );
		var arr = variables.jReflectArray.newInstance( variables.jClassClass, javaCast( "int", n ) );
		for ( var i = 1; i <= n; i++ ) {
			variables.jReflectArray.set( arr, javaCast( "int", i - 1 ), arguments.items[ i ] );
		}
		return arr;
	}

	private any function makeObjectArray( required array items ) {
		var n = arrayLen( arguments.items );
		var arr = variables.jReflectArray.newInstance( variables.jObjectClass, javaCast( "int", n ) );
		for ( var i = 1; i <= n; i++ ) {
			variables.jReflectArray.set( arr, javaCast( "int", i - 1 ), arguments.items[ i ] );
		}
		return arr;
	}

}
