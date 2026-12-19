<cfscript>
/**
 * Self-contained CFML / BoxLang / CommandBox test suite for paymos-sdk.
 * Runs under CommandBox (`box execute tests/run_tests.cfm`) or BoxLang (`boxlang tests/run_tests.cfm`).
 */

// Resolve package root reliably regardless of working directory and preserve existing mappings
scriptDir = getDirectoryFromPath( getCurrentTemplatePath() );
repoRoot = getDirectoryFromPath( left( scriptDir, len( scriptDir ) - 1 ) );
appSettings = getApplicationSettings();
mergedMappings = structKeyExists( appSettings, "mappings" ) && isStruct( appSettings.mappings )
	? duplicate( appSettings.mappings )
	: {};
mergedMappings[ "/paymosSdk" ] = repoRoot;
cfapplication( action = "update", mappings = mergedMappings );

// Instantiate SDK components via registered root mapping
catalog = createObject( "component", "paymosSdk.models.PaymosCatalog" ).init();
problemDetails = createObject( "component", "paymosSdk.models.ProblemDetails" ).init( catalog );
checkoutUrl = createObject( "component", "paymosSdk.models.CheckoutUrl" ).init( catalog, problemDetails );
signer = createObject( "component", "paymosSdk.models.PaymosSigner" ).init( catalog, problemDetails, checkoutUrl );
webhookVerifier = createObject( "component", "paymosSdk.models.WebhookVerifier" ).init( catalog, problemDetails, checkoutUrl, signer );

stats = { "passed": 0, "failed": 0, "failures": [] };

function assertTrue( required boolean cond, required string label ) {
	if ( arguments.cond ) {
		stats.passed++;
	} else {
		stats.failed++;
		arrayAppend( stats.failures, "FAIL [assertTrue]: " & arguments.label );
	}
}

function assertFalse( required boolean cond, required string label ) {
	if ( !arguments.cond ) {
		stats.passed++;
	} else {
		stats.failed++;
		arrayAppend( stats.failures, "FAIL [assertFalse]: " & arguments.label );
	}
}

function assertEqualsExact( required any expected, required any actual, required string label ) {
	var expStr = javaCast( "string", arguments.expected );
	var actStr = javaCast( "string", arguments.actual );
	if ( compare( expStr, actStr ) == 0 ) {
		stats.passed++;
	} else {
		stats.failed++;
		arrayAppend(
			stats.failures,
			"FAIL [assertEqualsExact]: " & arguments.label & " | expected=<" & expStr & "> actual=<" & actStr & ">"
		);
	}
}

function assertNumericEquals( required numeric expected, required numeric actual, required string label ) {
	if ( arguments.expected == arguments.actual ) {
		stats.passed++;
	} else {
		stats.failed++;
		arrayAppend(
			stats.failures,
			"FAIL [assertNumericEquals]: " & arguments.label & " | expected=" & arguments.expected & " actual=" & arguments.actual
		);
	}
}

function assertThrows( required any fn, required string label, string expectedType = "" ) {
	var threw = false;
	var caughtType = "";
	try {
		arguments.fn();
	} catch ( any ex ) {
		threw = true;
		caughtType = structKeyExists( ex, "type" ) ? javaCast( "string", ex.type ) : "";
	}
	if ( !threw ) {
		stats.failed++;
		arrayAppend( stats.failures, "FAIL [assertThrows]: " & arguments.label & " (did not throw)" );
		return;
	}
	if ( len( arguments.expectedType ) && compareNoCase( caughtType, arguments.expectedType ) != 0 ) {
		stats.failed++;
		arrayAppend(
			stats.failures,
			"FAIL [assertThrows]: " & arguments.label & " | expected type=" & arguments.expectedType & " actual=" & caughtType
		);
		return;
	}
	stats.passed++;
}

function navigatePath( required struct data, required array pathParts ) {
	var cur = arguments.data;
	for ( var part in arguments.pathParts ) {
		if ( !isStruct( cur ) || !structKeyExists( cur, part ) ) {
			return "__MISSING__";
		}
		cur = cur[ part ];
	}
	return cur;
}

// =============================================================================
// 1. ALL 20/20 CONFORMANCE VECTORS FROM tests/contract.json
// =============================================================================
contractPath = scriptDir & "contract.json";
assertTrue( fileExists( contractPath ), "tests/contract.json exists" );
contract = deserializeJSON( fileRead( contractPath, "utf-8" ) );
vectors = contract[ "vectors" ];

// Vector 1: post_signing
vPost = vectors[ "post_signing" ];
assertEqualsExact( vPost[ "body_sha256" ], signer.bodyHash( vPost[ "body" ] ), "contract vector 1: post_signing body_sha256" );
signedPost = signer.signRequest(
	apiKey           = vPost[ "api_key" ],
	apiSecret        = vPost[ "api_secret" ],
	method           = vPost[ "method" ],
	path             = vPost[ "path" ],
	query            = vPost[ "query" ],
	body             = vPost[ "body" ],
	timestampSeconds = vPost[ "timestamp" ]
);
assertEqualsExact( vPost[ "signature" ], signedPost[ "signature" ], "contract vector 1: post_signing signature" );
assertEqualsExact( vPost[ "authorization" ], signedPost[ "authorization" ], "contract vector 1: post_signing authorization" );
assertEqualsExact( vPost[ "timestamp" ], signedPost[ "headers" ][ "X-Request-Timestamp" ], "contract vector 1: X-Request-Timestamp header" );

// Vector 2: post_empty_body_signing (bodyHash MUST be "", NEVER sha256(""))
vPostEmpty = vectors[ "post_empty_body_signing" ];
assertEqualsExact( "", signer.bodyHash( "" ), "contract vector 2: empty bodyHash is empty string" );
assertFalse(
	compare( signer.bodyHash( "" ), "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855" ) == 0,
	"contract vector 2: empty bodyHash is NEVER sha256('')"
);
signedPostEmpty = signer.signRequest(
	apiKey           = vPostEmpty[ "api_key" ],
	apiSecret        = vPostEmpty[ "api_secret" ],
	method           = vPostEmpty[ "method" ],
	path             = vPostEmpty[ "path" ],
	query            = vPostEmpty[ "query" ],
	body             = vPostEmpty[ "body" ],
	timestampSeconds = vPostEmpty[ "timestamp" ]
);
assertEqualsExact( vPostEmpty[ "body_sha256" ], signedPostEmpty[ "bodyHash" ], "contract vector 2: post_empty_body_signing body_sha256" );
assertEqualsExact( vPostEmpty[ "signature" ], signedPostEmpty[ "signature" ], "contract vector 2: post_empty_body_signing signature" );
assertEqualsExact( vPostEmpty[ "authorization" ], signedPostEmpty[ "authorization" ], "contract vector 2: post_empty_body_signing authorization" );

// Vector 3: get_query_signing (RFC 3986 encode-before-sort with repeated values)
vGetQuery = vectors[ "get_query_signing" ];
unsortedParams = structNew( "ordered" );
unsortedParams[ "status" ] = [ "paid_over", "paid" ];
unsortedParams[ "project_id" ] = "prj/a";
unsortedParams[ "limit" ] = "50";
builtQuery = signer.buildQuery( unsortedParams );
assertEqualsExact( vGetQuery[ "query" ], builtQuery, "contract vector 3: RFC 3986 encode-before-sort buildQuery" );
signedGetQuery = signer.signRequest(
	apiKey           = vGetQuery[ "api_key" ],
	apiSecret        = vGetQuery[ "api_secret" ],
	method           = vGetQuery[ "method" ],
	path             = vGetQuery[ "path" ],
	query            = unsortedParams,
	body             = vGetQuery[ "body" ],
	timestampSeconds = vGetQuery[ "timestamp" ]
);
assertEqualsExact( vGetQuery[ "signature" ], signedGetQuery[ "signature" ], "contract vector 3: get_query_signing signature" );
signedGetQueryRaw = signer.signRequest(
	apiKey           = vGetQuery[ "api_key" ],
	apiSecret        = vGetQuery[ "api_secret" ],
	method           = vGetQuery[ "method" ],
	path             = vGetQuery[ "path" ],
	query            = vGetQuery[ "query" ],
	body             = "",
	timestampSeconds = vGetQuery[ "timestamp" ]
);
assertEqualsExact( vGetQuery[ "signature" ], signedGetQueryRaw[ "signature" ], "contract vector 3: get_query_signing raw query signature" );

// Vector 4: webhook (multi-v1 with bogus first v1 and valid second v1)
vHook = vectors[ "webhook" ];
hookRes = webhookVerifier.verifyAndParseEnvelope(
	primarySecret    = vHook[ "secret" ],
	signatureHeader  = vHook[ "header" ],
	rawBody          = vHook[ "raw_body" ],
	nowSeconds       = vHook[ "now" ],
	toleranceSeconds = vHook[ "tolerance_seconds" ]
);
assertTrue( hookRes[ "valid" ], "contract vector 4: webhook multi-v1 valid" );
assertNumericEquals( 0, hookRes[ "matchedSecretIndex" ], "contract vector 4: matchedSecretIndex == 0" );
assertNumericEquals( 1, hookRes[ "matchedSignatureIndex" ], "contract vector 4: matchedSignatureIndex == 1" );
assertEqualsExact( "evt_123", hookRes[ "event" ][ "event_id" ], "contract vector 4: event_id" );
assertEqualsExact( "invoice.paid", hookRes[ "event" ][ "event_type" ], "contract vector 4: event_type" );
assertEqualsExact( "inv_123", hookRes[ "event" ][ "data" ][ "invoice_id" ], "contract vector 4: data.invoice_id" );

// Vectors 5..20: all 16 TON webhook conformance vectors
tonSec = vectors[ "ton_webhooks" ][ "secret" ];
tonNow = vectors[ "ton_webhooks" ][ "now" ];
tonVectors = vectors[ "ton_webhooks" ][ "vectors" ];
assertNumericEquals( 16, arrayLen( tonVectors ), "contract has exactly 16 TON webhook vectors (total 20 vectors)" );
for ( tonIdx = 1; tonIdx <= arrayLen( tonVectors ); tonIdx++ ) {
	tv = tonVectors[ tonIdx ];
	tvRes = webhookVerifier.verifyAndParseEnvelope(
		primarySecret    = tonSec,
		signatureHeader  = tv[ "header" ],
		rawBody          = tv[ "raw_body" ],
		nowSeconds       = tonNow,
		toleranceSeconds = 300
	);
	assertTrue( tvRes[ "valid" ], "contract TON vector " & tonIdx & " (" & tv[ "name" ] & "): valid" );
	assertEqualsExact( tv[ "event_id" ], tvRes[ "event" ][ "event_id" ], "TON vector " & tv[ "name" ] & ": event_id" );
	assertEqualsExact( tv[ "event_type" ], tvRes[ "event" ][ "event_type" ], "TON vector " & tv[ "name" ] & ": event_type" );
	assertNumericEquals( tv[ "version" ], tvRes[ "event" ][ "version" ], "TON vector " & tv[ "name" ] & ": version" );
	for ( expItem in tv[ "expect" ] ) {
		actualVal = navigatePath( tvRes[ "event" ][ "data" ], expItem[ "path" ] );
		if ( isBoolean( expItem[ "value" ] ) && compare( expItem[ "value" ].getClass().getName(), "java.lang.Boolean" ) == 0 ) {
			assertTrue( isBoolean( actualVal ) && ( actualVal == expItem[ "value" ] ), "TON vector " & tv[ "name" ] & " path " & arrayToList( expItem[ "path" ], "." ) );
		} else if ( isNumeric( expItem[ "value" ] ) && compare( expItem[ "value" ].getClass().getName(), "java.lang.String" ) != 0 ) {
			assertNumericEquals( expItem[ "value" ], actualVal, "TON vector " & tv[ "name" ] & " path " & arrayToList( expItem[ "path" ], "." ) );
		} else {
			assertEqualsExact( expItem[ "value" ], actualVal, "TON vector " & tv[ "name" ] & " path " & arrayToList( expItem[ "path" ], "." ) );
		}
	}
}

// Contract problem_details fixtures (flat & multi)
pdFlatJson = problemDetails.encodeJson( vectors[ "problem_details" ][ "flat" ] );
pdFlat = problemDetails.parseStrict( pdFlatJson, 409 );
assertFalse( structIsEmpty( pdFlat ), "contract problem_details.flat parses strictly" );
assertNumericEquals( 409, pdFlat[ "status" ], "problem_details.flat status == 409" );
assertEqualsExact( "conflict", pdFlat[ "code" ], "problem_details.flat code" );
assertEqualsExact( "client_request_id", pdFlat[ "field" ], "problem_details.flat field" );

pdMultiJson = problemDetails.encodeJson( vectors[ "problem_details" ][ "multi" ] );
pdMulti = problemDetails.parseStrict( pdMultiJson, 400 );
assertFalse( structIsEmpty( pdMulti ), "contract problem_details.multi parses strictly" );
assertEqualsExact( "Validation failed.", pdMulti[ "detail" ], "problem_details.multi preserves top-level detail" );
assertEqualsExact( "validation_failed", pdMulti[ "code" ], "problem_details.multi preserves top-level code" );
assertFalse( structKeyExists( pdMulti, "field" ), "problem_details.multi never promotes first item field to top-level" );
assertNumericEquals( 1, arrayLen( pdMulti[ "errors" ] ), "problem_details.multi has 1 field error" );

// Contract invoice payment_url fixtures validate against CheckoutUrl
for ( invKey in [ "create_single_product", "create_multi_product", "legacy_without_products", "null_products" ] ) {
	invPayUrl = vectors[ "invoices" ][ invKey ][ "response" ][ "payment_url" ];
	assertTrue( checkoutUrl.isValid( invPayUrl ), "contract invoice " & invKey & " payment_url is valid" );
}

// =============================================================================
// 2. STRICT HOSTED CHECKOUT URL ALLOWLIST & BYPASS TESTS
// =============================================================================
assertEqualsExact(
	"https://checkout.paymos.io/invoice/inv_74BPZFhr9qy9Uz2fbRkdJX",
	checkoutUrl.validate( "https://checkout.paymos.io/invoice/inv_74BPZFhr9qy9Uz2fbRkdJX" ),
	"valid canonical checkout.paymos.io URL"
);
assertEqualsExact(
	"https://pay.paymos.io/i/inv_prod_1",
	checkoutUrl.validate( "https://pay.paymos.io/i/inv_prod_1" ),
	"valid canonical pay.paymos.io short URL"
);
assertEqualsExact(
	"https://checkout.paymos.io/invoice/inv_abc-123",
	checkoutUrl.buildInvoiceUrl( "inv_abc-123" ),
	"buildInvoiceUrl produces canonical URL"
);
assertEqualsExact(
	"https://pay.paymos.io/i/inv_abc-123",
	checkoutUrl.buildShortInvoiceUrl( "inv_abc-123" ),
	"buildShortInvoiceUrl produces canonical short URL"
);
assertEqualsExact(
	"inv_abc-123",
	checkoutUrl.extractInvoiceId( "https://checkout.paymos.io/invoice/inv_abc-123" ),
	"extractInvoiceId from checkout.paymos.io"
);
assertEqualsExact(
	"inv_abc-123",
	checkoutUrl.extractInvoiceId( "https://pay.paymos.io/i/inv_abc-123" ),
	"extractInvoiceId from pay.paymos.io"
);

rejectedCheckoutUrls = [
	"",
	"https://checkout.paymos.io/invoice/inv_1?redirect=https://evil.example",
	"https://checkout.paymos.io/invoice/inv_1##frag",
	"https://checkout.paymos.io/invoice/inv_1%2f..%2fadmin",
	"https://checkout.paymos.io/invoice/../admin",
	"https://checkout.paymos.io:443/invoice/inv_1",
	"https://pay.paymos.io:443/i/inv_1",
	"https://checkout.paymos.io./invoice/inv_1",
	"https://user:pass@checkout.paymos.io/invoice/inv_1",
	"https://checkout.paymos.io/invoice/pk_live_leaked123",
	"https://checkout.paymos.io/invoice/sk_test_leaked123",
	"https://checkout.paymos.io/invoice/whsec_leaked123",
	"http://checkout.paymos.io/invoice/inv_1",
	"HTTPS://checkout.paymos.io/invoice/inv_1",
	"javascript:alert(1)",
	"data:text/html,<script>alert(1)</script>",
	"https://checkout.paymos.io/invoice/inv_1 ",
	" https://checkout.paymos.io/invoice/inv_1",
	"https://checkout.paymos.io/invoice/inv_1" & chr( 10 ),
	"https://checkout.paymos.io/invoice/inv_" & chr( 233 ),
	"https://" & "paymos.io/pay/inv_1",
	"https://" & "paymos.io/i/inv_1",
	"https://checkout.paymos.io/i/inv_1",
	"https://pay.paymos.io/invoice/inv_1",
	"https://checkout.paymos.io/invoice/inv_1/extra",
	"https://evil.example.com/invoice/inv_1"
];
for ( badUrl in rejectedCheckoutUrls ) {
	assertFalse( checkoutUrl.isValid( badUrl ), "rejects invalid checkout URL: " & badUrl );
}

// API origin lock tests (rejects non-canonical origins by default; allows IPv6 loopback ONLY with allowLoopbackHttp=true)
assertEqualsExact( "https://api.paymos.io", checkoutUrl.validateApiOrigin( "https://api.paymos.io" ), "locks canonical API origin" );
assertEqualsExact( "https://api.paymos.io", checkoutUrl.validateApiOrigin( "https://api.paymos.io/" ), "normalizes trailing slash on API origin" );
assertEqualsExact( "http://[::1]:8080", checkoutUrl.validateApiOrigin( "http://[::1]:8080", true ), "M-05: allows IPv6 loopback http://[::1]:8080 when allowLoopbackHttp=true" );
assertEqualsExact( "http://[::1]:8080", checkoutUrl.validateApiOrigin( "http://[::1]:8080/", true ), "M-05: normalizes trailing slash on IPv6 loopback" );
for ( badOrigin in [ "http://api.paymos.io", "https://api.paymos.io:443", "https://evil.example.com", "https://checkout.paymos.io", "http://127.0.0.1:8080", "http://[::1]:8080" ] ) {
	assertThrows( function() { checkoutUrl.validateApiOrigin( badOrigin ); }, "rejects non-canonical API origin: " & badOrigin );
}

// =============================================================================
// 3. CREDENTIAL PAIRING & /v1/balances pk_* REFUSAL TESTS
// =============================================================================
pkLiveMeta = signer.validateCredentialPair( "pk_live_demo1", "sk_live_demo1" );
assertEqualsExact( "payment", pkLiveMeta[ "role" ], "pk_live_ role == payment" );
assertEqualsExact( "live", pkLiveMeta[ "environment" ], "pk_live_ env == live" );
assertEqualsExact( "pk_live_****", pkLiveMeta[ "maskedKey" ], "pk_live_ maskedKey" );

rkLiveMeta = signer.validateCredentialPair( "rk_live_demo1", "sk_live_demo1" );
assertEqualsExact( "payout", rkLiveMeta[ "role" ], "rk_live_ role == payout" );
assertEqualsExact( "live", rkLiveMeta[ "environment" ], "rk_live_ env == live" );
assertEqualsExact( "rk_live_****", rkLiveMeta[ "maskedKey" ], "rk_live_ maskedKey" );

pkTestMeta = signer.validateCredentialPair( "pk_test_demo1", "sk_test_demo1" );
assertEqualsExact( "payment", pkTestMeta[ "role" ], "pk_test_ role == payment" );
assertEqualsExact( "sandbox", pkTestMeta[ "environment" ], "pk_test_ env == sandbox" );

rkTestMeta = signer.validateCredentialPair( "rk_test_demo1", "sk_test_demo1" );
assertEqualsExact( "payout", rkTestMeta[ "role" ], "rk_test_ role == payout" );
assertEqualsExact( "sandbox", rkTestMeta[ "environment" ], "rk_test_ env == sandbox" );

// Payout key rk_* CAN sign /v1/balances
rkBalSig = signer.signRequest( "rk_live_demo1", "sk_live_demo1", "GET", "/v1/balances", "", "", 1700000000 );
assertTrue( find( "HMAC-SHA256 rk_live_demo1:", rkBalSig[ "authorization" ] ) == 1, "rk_live_* signs GET /v1/balances" );

// C-05: Strict route-vs-role & environment enforcement across raw AND multi-pass percent-decoded paths
// 1. Refuse anonymous /v1/time (raw and percent-encoded)
assertThrows(
	function() { signer.signRequest( "pk_test_demo1", "sk_test_demo1", "GET", "/v1/time", "", "", 1700000000 ); },
	"C-05: signer refuses /v1/time",
	"Paymos.PermissionError"
);
assertThrows(
	function() { signer.signRequest( "pk_test_demo1", "sk_test_demo1", "GET", "/v1/%74ime", "", "", 1700000000 ); },
	"C-05: signer refuses percent-encoded /v1/%74ime",
	"Paymos.PermissionError"
);
// 2. Refuse /v1/sandbox/* with live credentials (raw and percent-encoded)
assertThrows(
	function() { signer.signRequest( "pk_live_demo1", "sk_live_demo1", "POST", "/v1/sandbox/invoices/inv_1/simulate-payment", "", "{}", 1700000000 ); },
	"C-05: signer refuses live pk_live_* on /v1/sandbox/*",
	"Paymos.PermissionError"
);
assertThrows(
	function() { signer.signRequest( "rk_live_demo1", "sk_live_demo1", "POST", "/v1/%73andbox/withdrawals/wdr_1/simulate-completion", "", "{}", 1700000000 ); },
	"C-05: signer refuses live rk_live_* on percent-encoded /v1/%73andbox/*",
	"Paymos.PermissionError"
);
// Sandbox test keys ARE allowed on matching sandbox role routes
assertTrue(
	find( "HMAC-SHA256 pk_test_demo1:", signer.signRequest( "pk_test_demo1", "sk_test_demo1", "POST", "/v1/sandbox/invoices/inv_1/simulate-payment", "", "{}", 1700000000 )[ "authorization" ] ) == 1,
	"C-05: pk_test_* allowed on /v1/sandbox/invoices/*"
);
assertTrue(
	find( "HMAC-SHA256 rk_test_demo1:", signer.signRequest( "rk_test_demo1", "sk_test_demo1", "POST", "/v1/sandbox/withdrawals/wdr_1/simulate-completion", "", "{}", 1700000000 )[ "authorization" ] ) == 1,
	"C-05: rk_test_* allowed on /v1/sandbox/withdrawals/*"
);
// 3. Payment key pk_* refused on payout routes (including percent-encoded & sandbox withdrawals)
assertThrows(
	function() { signer.signRequest( "pk_live_demo1", "sk_live_demo1", "GET", "/v1/balances", "", "", 1700000000 ); },
	"signer refuses pk_live_* on /v1/balances",
	"Paymos.PermissionError"
);
assertThrows(
	function() { signer.signRequest( "pk_test_demo1", "sk_test_demo1", "GET", "/v1/%62alances", "", "", 1700000000 ); },
	"C-05: signer refuses pk_test_* on percent-encoded /v1/%62alances",
	"Paymos.PermissionError"
);
assertThrows(
	function() { signer.authorizationHeader( "pk_test_demo1", "sk_test_demo1", "1700000000", "GET", "/v1/balances", "", "" ); },
	"authorizationHeader refuses pk_test_* on /v1/balances",
	"Paymos.PermissionError"
);
assertThrows(
	function() { signer.signRequest( "pk_test_demo1", "sk_test_demo1", "POST", "/v1/withdrawals", "", "{}", 1700000000 ); },
	"signer refuses pk_test_* on /v1/withdrawals",
	"Paymos.PermissionError"
);
assertThrows(
	function() { signer.signRequest( "pk_test_demo1", "sk_test_demo1", "POST", "/v1/sandbox/withdrawals/wdr_1/simulate-completion", "", "{}", 1700000000 ); },
	"C-05: signer refuses pk_test_* on /v1/sandbox/withdrawals/*",
	"Paymos.PermissionError"
);
// 4. Payout key rk_* refused on payment routes (invoices, payment-channels, payment-channel-deposits, refunds, sandbox payment routes)
for ( rkForbiddenPath in [ "/v1/invoices", "/v1/%69nvoices", "/v1/payment-channels", "/v1/payment-channel-deposits", "/v1/refunds", "/v1/sandbox/invoices/inv_1/simulate-payment", "/v1/sandbox/payment-channels/pch_1/simulate-deposit", "/v1/sandbox/refunds/wdr_1/simulate" ] ) {
	assertThrows(
		function() { signer.signRequest( "rk_test_demo1", "sk_test_demo1", "GET", rkForbiddenPath, "", "", 1700000000 ); },
		"C-05: signer refuses rk_test_* on " & rkForbiddenPath,
		"Paymos.PermissionError"
	);
}

// M-02: Explicit 0 / "0" / "000" / 0.0 / false timestamps MUST throw (never silently default to now)
for ( badTs in [ 0, "0", "000", 0.0, false ] ) {
	assertThrows(
		function() { signer.signRequest( "pk_test_demo1", "sk_test_demo1", "GET", "/v1/invoices", "", "", badTs ); },
		"M-02: signRequest rejects explicit invalid timestamp: " & javaCast( "string", badTs ),
		"Paymos.ValidationError"
	);
}
// Omitted timestampSeconds cleanly defaults to current epoch
autoTsSigned = signer.signRequest( apiKey = "pk_test_demo1", apiSecret = "sk_test_demo1", method = "GET", path = "/v1/invoices" );
assertTrue( val( autoTsSigned[ "timestamp" ] ) > 1700000000, "M-02: omitted timestampSeconds defaults to current Unix epoch" );

// L-02: stringToSign / authorizationHeader enforce canonical RFC 3986 encoded & sorted query order
assertThrows(
	function() { signer.stringToSign( "1700000000", "GET", "/v1/invoices", "?z=1&a=2", "" ); },
	"L-02: stringToSign rejects unsorted query string",
	"Paymos.ValidationError"
);
assertThrows(
	function() { signer.authorizationHeader( "pk_test_demo1", "sk_test_demo1", "1700000000", "GET", "/v1/invoices", "?project_id=prj%2fa", "" ); },
	"L-02: authorizationHeader rejects lowercase hex percent-encoding in query",
	"Paymos.ValidationError"
);

// Reject mismatched environments, uppercase prefixes, widget keys, non-sk secrets
badCredPairs = [
	[ "pk_live_demo1", "sk_test_demo1" ],
	[ "rk_test_demo1", "sk_live_demo1" ],
	[ "PK_LIVE_demo1", "sk_live_demo1" ],
	[ "pk_live_demo1", "SK_LIVE_demo1" ],
	[ "rk_live_demo1", "rs_live_demo1" ],
	[ "wgt_demo1",     "sk_live_demo1" ],
	[ "pk_test_demo1", "plain_secret"  ],
	[ "pk_test:bad",   "sk_test_demo1" ]
];
for ( pair in badCredPairs ) {
	assertThrows(
		function() { signer.validateCredentialPair( pair[ 1 ], pair[ 2 ] ); },
		"rejects invalid credential pair: " & pair[ 1 ] & " / " & left( pair[ 2 ], 8 )
	);
}

// Signer rejects active secret in path or query
assertThrows(
	function() { signer.signRequest( "pk_test_demo1", "sk_test_sec99", "GET", "/v1/invoices/sk_test_sec99", "", "", 1700000000 ); },
	"signer rejects secret in path"
);
assertThrows(
	function() { signer.signRequest( "pk_test_demo1", "sk_test_sec99", "GET", "/v1/invoices", { "q": "%73k_test_sec99" }, "", 1700000000 ); },
	"signer rejects percent-encoded secret in query"
);
redSummary = signer.formatRedactedSummary( signedPost );
assertFalse( find( signedPost[ "signature" ], redSummary ) > 0, "redacted summary omits signature" );
assertTrue( find( "[REDACTED]", redSummary ) > 0, "redacted summary includes [REDACTED]" );

// =============================================================================
// 4. WEBHOOK VERIFIER SECURITY & ROTATION TESTS
// =============================================================================
secPrimary = "whsec_primary_rotation_001";
secPrevious = "whsec_previous_rotation_002";
sampleHookBody = '{"event_id":"evt_rot_1","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{"invoice_id":"inv_rot_1"}}';

hdrPrimary = webhookVerifier.generateHeader( secPrimary, sampleHookBody, 1700000000 );
hdrPrevious = webhookVerifier.generateHeader( secPrevious, sampleHookBody, 1700000000 );
hdrRotated = webhookVerifier.generateRotatedHeader( secPrimary, secPrevious, sampleHookBody, 1700000000 );

resPrim = webhookVerifier.verify( secPrimary, hdrPrimary, sampleHookBody, secPrevious, 1700000050, 300 );
assertTrue( resPrim[ "valid" ], "webhook verifies with primary secret" );
assertNumericEquals( 0, resPrim[ "matchedSecretIndex" ], "primary matchedSecretIndex == 0" );

resPrev = webhookVerifier.verify( secPrimary, hdrPrevious, sampleHookBody, secPrevious, 1700000050, 300 );
assertTrue( resPrev[ "valid" ], "webhook verifies with rotated previousSecret" );
assertNumericEquals( 1, resPrev[ "matchedSecretIndex" ], "previousSecret matchedSecretIndex == 1" );

resRotOnlyPrev = webhookVerifier.verify( secPrevious, hdrRotated, sampleHookBody, "", 1700000000, 300 );
assertTrue( resRotOnlyPrev[ "valid" ], "dual-v1 rotated header matches second v1 with previous secret" );
assertNumericEquals( 1, resRotOnlyPrev[ "matchedSignatureIndex" ], "dual-v1 matchedSignatureIndex == 1" );

// Replay window bounds (0..86400s)
assertTrue( webhookVerifier.verify( secPrimary, hdrPrimary, sampleHookBody, "", 1700000000, 0 )[ "valid" ], "tolerance 0 accepts exact match" );
assertFalse( webhookVerifier.verify( secPrimary, hdrPrimary, sampleHookBody, "", 1700000001, 0 )[ "valid" ], "tolerance 0 rejects 1s skew" );
assertEqualsExact( "TIMESTAMP_SKEW", webhookVerifier.verify( secPrimary, hdrPrimary, sampleHookBody, "", 1700000301, 300 )[ "reason" ], "301s skew rejected" );
assertTrue( webhookVerifier.verify( secPrimary, hdrPrimary, sampleHookBody, "", 1700086400, 86400 )[ "valid" ], "max 86400s tolerance boundary accepted" );
assertEqualsExact( "INVALID_TOLERANCE", webhookVerifier.verify( secPrimary, hdrPrimary, sampleHookBody, "", 1700000000, 86401 )[ "reason" ], "86401s tolerance rejected" );
assertEqualsExact( "INVALID_TOLERANCE", webhookVerifier.verify( secPrimary, hdrPrimary, sampleHookBody, "", 1700000000, -1 )[ "reason" ], "negative tolerance rejected" );

// Strict header map extraction: valid canonical, reject alias, reject duplicate
hdrMapOk = structNew( "ordered" );
hdrMapOk[ "X-Webhook-Signature" ] = hdrPrimary;
assertTrue( webhookVerifier.verifyHeaders( hdrMapOk, sampleHookBody, secPrimary, "", 1700000000, 300 )[ "valid" ], "verifyHeaders accepts canonical X-Webhook-Signature" );

// Never accept non-canonical alias header
aliasHeaderName = "X-Paymos-" & "Signature";
hdrMapAlias = structNew( "ordered" );
hdrMapAlias[ aliasHeaderName ] = hdrPrimary;
resAlias = webhookVerifier.verifyHeaders( hdrMapAlias, sampleHookBody, secPrimary, "", 1700000000, 300 );
assertFalse( resAlias[ "valid" ], "verifyHeaders rejects non-canonical alias header" );
assertEqualsExact( "FORBIDDEN_HEADER_ALIAS", resAlias[ "reason" ], "verifyHeaders alias failure reason" );

// Reject alias even when canonical header is ALSO present
hdrMapBoth = structNew( "ordered" );
hdrMapBoth[ "X-Webhook-Signature" ] = hdrPrimary;
hdrMapBoth[ aliasHeaderName ] = hdrPrimary;
assertEqualsExact( "FORBIDDEN_HEADER_ALIAS", webhookVerifier.verifyHeaders( hdrMapBoth, sampleHookBody, secPrimary, "", 1700000000, 300 )[ "reason" ], "rejects alias alongside canonical header" );

// Reject duplicate X-Webhook-Signature multi-value header
hdrMapDup = structNew( "ordered" );
hdrMapDup[ "X-Webhook-Signature" ] = [ hdrPrimary, hdrPrimary ];
assertEqualsExact( "MALFORMED_HEADER", webhookVerifier.verifyHeaders( hdrMapDup, sampleHookBody, secPrimary, "", 1700000000, 300 )[ "reason" ], "rejects duplicate X-Webhook-Signature values" );

// H-03: Reject header names containing whitespace or non-RFC-9110 tchar characters fail-closed
hdrMapSpace = structNew( "ordered" );
hdrMapSpace[ " X-Webhook-Signature" ] = hdrPrimary;
assertEqualsExact( "MALFORMED_HEADER", webhookVerifier.verifyHeaders( hdrMapSpace, sampleHookBody, secPrimary, "", 1700000000, 300 )[ "reason" ], "H-03: rejects leading space in header name" );
hdrMapBadChar = structNew( "ordered" );
hdrMapBadChar[ "X-Webhook-Signature" ] = hdrPrimary;
hdrMapBadChar[ "Bad Header" ] = "value";
assertEqualsExact( "MALFORMED_HEADER", webhookVerifier.verifyHeaders( hdrMapBadChar, sampleHookBody, secPrimary, "", 1700000000, 300 )[ "reason" ], "H-03: rejects non-tchar space in sibling header name" );

// M-04 & L-03: Default secrets in WebhookVerifier.init() + non-simple previousSecret fails closed
defaultedVerifier = createObject( "component", "paymosSdk.models.WebhookVerifier" ).init(
	defaultSecret         = secPrimary,
	defaultPreviousSecret = secPrevious
);
assertTrue(
	defaultedVerifier.verifyHeadersAndParseEnvelope( headers = hdrMapOk, rawBody = sampleHookBody, nowSeconds = 1700000000, toleranceSeconds = 300 )[ "valid" ],
	"M-04: verifyHeadersAndParseEnvelope uses configured defaultSecret"
);
assertEqualsExact(
	"INVALID_SECRET",
	webhookVerifier.verify( secPrimary, hdrPrimary, sampleHookBody, [ "not_a_string" ], 1700000000, 300 )[ "reason" ],
	"L-03: non-simple previousSecret fails closed with INVALID_SECRET"
);
assertEqualsExact(
	"INVALID_CLOCK",
	webhookVerifier.verify( secPrimary, hdrPrimary, sampleHookBody, "", 0, 300 )[ "reason" ],
	"explicit nowSeconds=0 fails closed with INVALID_CLOCK"
);

// Reject invalid secrets, malformed headers, uppercase hex, leading zero t, oversized payload (> 1 MiB)
assertEqualsExact( "INVALID_SECRET", webhookVerifier.verify( "WHSEC_upper", hdrPrimary, sampleHookBody, "", 1700000000, 300 )[ "reason" ], "rejects uppercase WHSEC_" );
assertEqualsExact( "MALFORMED_HEADER", webhookVerifier.verify( secPrimary, "t=0,v1=" & repeatString( "a", 64 ), sampleHookBody, "", 1700000000, 300 )[ "reason" ], "rejects t=0" );
assertEqualsExact( "MALFORMED_HEADER", webhookVerifier.verify( secPrimary, "t=01700000000,v1=" & repeatString( "a", 64 ), sampleHookBody, "", 1700000000, 300 )[ "reason" ], "rejects leading-zero t" );
assertEqualsExact( "MALFORMED_HEADER", webhookVerifier.verify( secPrimary, "t=1700000000,v1=" & repeatString( "A", 64 ), sampleHookBody, "", 1700000000, 300 )[ "reason" ], "rejects uppercase hex v1" );
tooManyV1 = "t=1700000000";
for ( idx17 = 1; idx17 <= 17; idx17++ ) {
	tooManyV1 &= ",v1=" & repeatString( "a", 64 );
}
assertEqualsExact( "MALFORMED_HEADER", webhookVerifier.verify( secPrimary, tooManyV1, sampleHookBody, "", 1700000000, 300 )[ "reason" ], "rejects >16 v1 signatures" );

oversizedBody = repeatString( "x", 1048577 );
assertEqualsExact( "PAYLOAD_TOO_LARGE", webhookVerifier.verify( secPrimary, hdrPrimary, oversizedBody, "", 1700000000, 300 )[ "reason" ], "rejects >1 MiB webhook body" );

// Valid signature over non-envelope JSON fails verifyAndParseEnvelope with INVALID_ENVELOPE
nonEnvBody = '{"hello":"world"}';
nonEnvHdr = webhookVerifier.generateHeader( secPrimary, nonEnvBody, 1700000000 );
assertTrue( webhookVerifier.verify( secPrimary, nonEnvHdr, nonEnvBody, "", 1700000000, 300 )[ "valid" ], "verify succeeds on arbitrary signed raw body" );
assertEqualsExact( "INVALID_ENVELOPE", webhookVerifier.verifyAndParseEnvelope( secPrimary, nonEnvHdr, nonEnvBody, "", 1700000000, 300 )[ "reason" ], "verifyAndParseEnvelope rejects non-envelope JSON" );

// =============================================================================
// 5. RFC 9457 PROBLEM DETAILS & FAIL-CLOSED O(N) REDACTION TESTS
// =============================================================================
pdHeaders = problemDetails.responseHeaders();
assertEqualsExact( "application/problem+json; charset=utf-8", pdHeaders[ "Content-Type" ], "RFC 9457 Content-Type header" );
assertEqualsExact( "nosniff", pdHeaders[ "X-Content-Type-Options" ], "RFC 9457 X-Content-Type-Options header" );
assertEqualsExact( "no-store", pdHeaders[ "Cache-Control" ], "RFC 9457 Cache-Control header" );

// Even when detail is omitted, the first item of errors MUST NOT become top-level detail, code, or field
jsonNoDetail = '{"type":"about:blank","title":"Bad Request","status":400,"code":"validation_failed","errors":[{"code":"field_required","field":"currency","message":"Currency is required."},{"code":"invalid_amount","field":"amount","message":"Amount must be positive."}]}';
pdNoDetail = problemDetails.parseStrict( jsonNoDetail, 400 );
assertFalse( structIsEmpty( pdNoDetail ), "parseStrict succeeds when detail omitted" );
assertEqualsExact( "Bad Request", pdNoDetail[ "detail" ], "top-level detail falls back to title, never first item of errors" );
assertEqualsExact( "validation_failed", pdNoDetail[ "code" ], "top-level code preserved" );
assertFalse( structKeyExists( pdNoDetail, "field" ), "top-level field NOT promoted from field-level errors" );
assertNumericEquals( 2, arrayLen( pdNoDetail[ "errors" ] ), "preserves all 2 field errors" );
noDetailSummary = problemDetails.toSafeSummary( pdNoDetail );
assertFalse( find( "Currency is required.", noDetailSummary ) > 0, "summary does not promote first field error message" );
assertTrue( find( "(2 field errors)", noDetailSummary ) > 0, "summary reports field error count" );

// Raw HTML error response with secret never leaks HTML or secret
pdHtmlFallback = problemDetails.parseOrFallback( 502, "<html><body>Bad Gateway sk_test_secret999</body></html>" );
assertNumericEquals( 502, pdHtmlFallback[ "status" ], "HTML fallback status 502" );
assertFalse( find( "<html>", pdHtmlFallback[ "detail" ] ) > 0, "HTML fallback never leaks HTML" );
assertFalse( find( "sk_test_secret999", pdHtmlFallback[ "detail" ] ) > 0, "HTML fallback never leaks secret" );
assertEqualsExact( "https://paymos.io/docs/errors/codes##bad_gateway", pdHtmlFallback[ "type" ], "HTML fallback type URI" );

// Redactor: raw secrets + HMAC-SHA256 + t=...,v1=...
rawLeak = "Auth failed HMAC-SHA256 pk_test_abc:dGVzdHNpZw== with sk_test_mysec1, whsec_myhook1, and t=1700000000,v1=8f62822925c2d12af1b822edcc1e9392ce064c20d003cbbc11f131485348005b";
redRaw = problemDetails.redactSecrets( rawLeak );
assertFalse( find( "pk_test_abc", redRaw ) > 0, "redacts pk_test in HMAC header" );
assertFalse( find( "dGVzdHNpZw==", redRaw ) > 0, "redacts base64 sig in HMAC header" );
assertFalse( find( "sk_test_mysec1", redRaw ) > 0, "redacts sk_test_*" );
assertFalse( find( "whsec_myhook1", redRaw ) > 0, "redacts whsec_*" );
assertFalse( find( "8f62822925c2d12a", redRaw ) > 0, "redacts v1 hex digest in t=...,v1=..." );
assertTrue( find( "HMAC-SHA256 [REDACTED]", redRaw ) > 0, "preserves HMAC-SHA256 scheme with [REDACTED]" );
assertTrue( find( "t=1700000000,v1=[REDACTED]", redRaw ) > 0, "redacts v1 digest inside t=...,v1=..." );

// Benign text and masked placeholders remain intact
assertEqualsExact( "Fee 1.0% with key pk_test_****.", problemDetails.redactSecrets( "Fee 1.0% with key pk_test_****." ), "preserves benign text and masked key" );

// Single and multi-pass %XX percent-encoded secrets
redPct1 = problemDetails.redactSecrets( "Token=%73%6b%5f%74%65%73%74%5fsec123 ok" );
assertEqualsExact( "Token=[REDACTED] ok", redPct1, "redacts single-pass %XX secret" );

redPct3 = problemDetails.redactSecrets( "Leak %252573k_test_sec999 end" );
assertEqualsExact( "Leak [REDACTED] end", redPct3, "redacts 3-pass %XX secret" );

// JSON \u00XX and double-escaped \\u00XX
redJsonEsc = problemDetails.redactSecrets( '{"msg":"bad \u0073k\u005ftest\u005fsec456"}' );
assertFalse( find( "sec456", redJsonEsc ) > 0, "redacts JSON \u00XX secret" );
assertFalse( find( "\u0073", redJsonEsc ) > 0, "removes \u00XX escape of secret" );
assertTrue( find( "[REDACTED]", redJsonEsc ) > 0, "emits [REDACTED] for \u00XX secret" );

redDoubleJson = problemDetails.redactSecrets( "bad \\u0073k_test_sec789 ok" );
assertFalse( find( "sec789", redDoubleJson ) > 0, "redacts double-escaped \\u00XX secret" );

// Extended Unicode brace escapes \u{...}
redBrace = problemDetails.redactSecrets( "bad \u{73}\u{6b}\u{5f}live_bracesec99 ok" );
assertFalse( find( "bracesec99", redBrace ) > 0, "redacts \u{...} escaped sk_live_ secret" );
assertEqualsExact( "bad [REDACTED] ok", redBrace, "exact span replacement for \u{...}" );

redBraceCtrl = problemDetails.redactSecrets( "prefix\u{a}sk_live_ctrlbrace1 ok" );
assertFalse( find( "ctrlbrace1", redBraceCtrl ) > 0, "redacts secret after \u{a} control prefix" );

// Control-byte prefixes %0A and %09 right before credentials
redCtrl0A = problemDetails.redactSecrets( "foo%0Ask_live_newline99 bar" );
assertFalse( find( "newline99", redCtrl0A ) > 0, "redacts secret preceded by %0A" );
assertEqualsExact( "foo%0A[REDACTED] bar", redCtrl0A, "exact span after %0A prefix" );

redCtrl09 = problemDetails.redactSecrets( "foo%09whsec_tab99 bar" );
assertFalse( find( "tab99", redCtrl09 ) > 0, "redacts whsec_ preceded by %09" );
assertEqualsExact( "foo%09[REDACTED] bar", redCtrl09, "exact span after %09 prefix" );

// HMAC-SHA256%09 and HMAC-SHA256+ variants
redHmacTabPct = problemDetails.redactSecrets( "Authorization=HMAC-SHA256%09pk_test_key:AS+pbf8GlSGee9Oh5XhpasBpXB488AGEoqjDMx+dwak=" );
assertFalse( find( "pk_test_key", redHmacTabPct ) > 0, "redacts key in HMAC-SHA256%09" );
assertFalse( find( "AS+pbf8Gl", redHmacTabPct ) > 0, "redacts sig in HMAC-SHA256%09" );
assertTrue( find( "[REDACTED]", redHmacTabPct ) > 0, "emits [REDACTED] for HMAC-SHA256%09" );

redHmacPlus = problemDetails.redactSecrets( "auth=HMAC-SHA256+pk_test_key:AS+pbf8GlSGee9Oh5XhpasBpXB488AGEoqjDMx+dwak=" );
assertFalse( find( "pk_test_key", redHmacPlus ) > 0, "redacts key in HMAC-SHA256+" );
assertFalse( find( "AS+pbf8Gl", redHmacPlus ) > 0, "redacts sig in HMAC-SHA256+" );

redHmacPlusPct = problemDetails.redactSecrets( "auth=HMAC-SHA256%2Bpk_test_key%3AAS%2Bpbf8GlSGee9Oh5XhpasBpXB488AGEoqjDMx%2Bdwak%3D" );
assertFalse( find( "pk_test_key", redHmacPlusPct ) > 0, "redacts key in HMAC-SHA256%2B...%3A..." );
assertFalse( find( "pbf8Gl", redHmacPlusPct ) > 0, "redacts sig in HMAC-SHA256%2B...%3A..." );

// Percent-encoded t=...,v1=...
redHookPct = problemDetails.redactSecrets( "hdr=t%3D1700000000%2Cv1%3D8f62822925c2d12af1b822edcc1e9392ce064c20d003cbbc11f131485348005b" );
assertFalse( find( "8f62822925c2d12a", redHookPct ) > 0, "redacts percent-encoded t=...,v1=..." );
assertTrue( find( "[REDACTED]", redHookPct ) > 0, "emits [REDACTED] for percent-encoded t=...,v1=..." );

// Deeply nested escape evasion (> 6 passes) fails closed to [REDACTED]
assertEqualsExact( "[REDACTED]", problemDetails.redactSecrets( "evasion %2525252525252573k_test_sec000" ), ">6 pass escape evasion fails closed" );

// C-02: Pass-0 prefix blinding regression tests (partially escaped secrets)
redPartialPct = problemDetails.redactSecrets( "sk_live_ab%63def" );
assertEqualsExact( "[REDACTED]", redPartialPct, "C-02: no Pass-0 prefix blinding on percent-escaped live secret" );
redPartialUni = problemDetails.redactSecrets( "sk_" & "live_a\u0062SUPERSECRET999999" );
assertFalse( find( "SUPERSECRET999999", redPartialUni ) > 0, "C-02: no Pass-0 prefix blinding on Unicode-escaped live secret" );
assertEqualsExact( "[REDACTED]", redPartialUni, "C-02: full replacement on partially Unicode-escaped secret" );
redPartialHmac = problemDetails.redactSecrets( "HMAC-SHA256 pk_test_key:ab%2Bcdef1234567890=" );
assertFalse( find( "cdef1234567890", redPartialHmac ) > 0, "C-02: no Pass-0 blinding on HMAC-SHA256 with %2B inside sig" );
assertEqualsExact( "HMAC-SHA256 [REDACTED]", redPartialHmac, "C-02: clean HMAC redaction with %2B inside sig" );
redPartialV1 = problemDetails.redactSecrets( "t=1700000000,v1=0123456789abcdef%30123456789abcdef0123456789abcdef0123456789abcde" );
assertFalse( find( "0123456789abcde", redPartialV1 ) > 0, "C-02: no Pass-0 blinding on partially %30-escaped v1 digest" );
assertEqualsExact( "t=1700000000,v1=[REDACTED]", redPartialV1, "C-02: full v1 digest redacted" );

// C-03 & R2-H-01: Special printable ASCII characters in credential bodies (!, @, #, $)
assertEqualsExact( "[REDACTED]", problemDetails.redactSecrets( "sk_live_!secret123" ), "C-03: redacts live secret starting with bang" );
assertEqualsExact( "[REDACTED]", problemDetails.redactSecrets( "whsec_$secret123" ), "C-03: redacts webhook secret starting with dollar" );
assertEqualsExact( "[REDACTED]", problemDetails.redactSecrets( "sk_live_##sec123" ), "R2-H-01: redacts live secret starting with hash" );
assertEqualsExact( "[REDACTED]", problemDetails.redactSecrets( "whsec_##hook99" ), "R2-H-01: redacts webhook secret starting with hash" );
assertEqualsExact( "[REDACTED].", problemDetails.redactSecrets( "sk_live_a!b@c##d$e." ), "R2-H-01: redacts punctuation-rich live secret preserving trailing period" );

// C-04 & R2-H-02: Bearer / Basic tokens, \v / \f / + / %09 separators, mixed-case Base64, prose preservation, and * inside HMAC key
redBearer = problemDetails.redactSecrets( "hdr=Bearer eyJhbGciOiJIUzI1NiJ9.payload.sig and Basic dXNlcjpzZWNyZXQ=" );
assertFalse( find( "eyJhbGci", redBearer ) > 0, "C-04: redacts Bearer JWT token" );
assertFalse( find( "dXNlcjpzZWNyZXQ=", redBearer ) > 0, "C-04: redacts Basic base64 credential" );
assertEqualsExact( 'WWW-Authenticate: Basic realm="Paymos"', problemDetails.redactSecrets( 'WWW-Authenticate: Basic realm="Paymos"' ), 'C-04: preserves Basic realm="Paymos"' );
redCtrlSep = problemDetails.redactSecrets( "HMAC-SHA256" & chr( 11 ) & "pk_test_****:dGVzdHNpZw== Bearer" & chr( 12 ) & "tok_1234567890" );
assertFalse( find( "dGVzdHNpZw==", redCtrlSep ) > 0, "C-04: redacts HMAC-SHA256 with \\v separator and masked key" );
assertFalse( find( "tok_1234567890", redCtrlSep ) > 0, "C-04: redacts Bearer token after \\f separator" );
assertEqualsExact( "Authorization: Basic [REDACTED]", problemDetails.redactSecrets( "Authorization: Basic YWRtaW46cGFz" ), "R2-H-02: redacts 12-char Basic Base64 credential" );
assertEqualsExact( "Authorization: Basic [REDACTED]", problemDetails.redactSecrets( "Authorization: Basic YWRtaW5wYXNz" ), "R2-H-02: redacts 12-char pure-letter mixed-case Basic Base64 credential" );
assertEqualsExact( "auth=Basic+[REDACTED]", problemDetails.redactSecrets( "auth=Basic+YWRtaW46cGFz" ), "R2-H-02: redacts Basic+ form-encoded credential" );
assertEqualsExact( "auth=Bearer+[REDACTED]", problemDetails.redactSecrets( "auth=Bearer+mySecretToken" ), "R2-H-02: redacts Bearer+ form-encoded camelCase token" );
assertEqualsExact( "auth=Bearer%09[REDACTED]", problemDetails.redactSecrets( "auth=Bearer%09mySecretToken" ), "R2-H-02: redacts Bearer%09 tab-separated token" );
assertEqualsExact( "auth=Bearer+[REDACTED]", problemDetails.redactSecrets( "auth=Bearer+abcdefghij" ), "R2-H-02: redacts lowercase token when separated by +" );
assertEqualsExact( "Basic details", problemDetails.redactSecrets( "Basic details" ), "R2-H-02: preserves plain prose 'Basic details'" );
assertEqualsExact( "Bearer token", problemDetails.redactSecrets( "Bearer token" ), "R2-H-02: preserves plain prose 'Bearer token'" );
assertEqualsExact( "Basic authentication", problemDetails.redactSecrets( "Basic authentication" ), "R2-H-02: preserves plain prose 'Basic authentication'" );
assertEqualsExact( "Bearer Authentication", problemDetails.redactSecrets( "Bearer Authentication" ), "R2-H-02: preserves Title-case prose 'Bearer Authentication'" );

// H-01: \b, \f, and double-escaped \\n/\\r/\\t/\\b/\\f boundary decoding
assertFalse( find( "bs_sec1", problemDetails.redactSecrets( "foo\bsk_live_bs_sec1" ) ) > 0, "H-01: redacts secret after \\b escape" );
assertFalse( find( "ff_sec1", problemDetails.redactSecrets( "foo\fwhsec_ff_sec1" ) ) > 0, "H-01: redacts secret after \\f escape" );
assertFalse( find( "dn_sec1", problemDetails.redactSecrets( "foo\\nsk_live_dn_sec1" ) ) > 0, "H-01: redacts secret after double-escaped \\\\n" );
assertFalse( find( "dt_sec1", problemDetails.redactSecrets( "foo\\twhsec_dt_sec1" ) ) > 0, "H-01: redacts secret after double-escaped \\\\t" );

// H-02: v1=<129 hex> and v1=<64 hex>xyz
longHex129 = repeatString( "a", 129 );
assertEqualsExact( "v1=[REDACTED]", problemDetails.redactSecrets( "v1=" & longHex129 ), "H-02: redacts 129-char v1 hex digest" );
hex64Tail = repeatString( "b", 64 ) & "xyz";
redHexTail = problemDetails.redactSecrets( "v1=" & hex64Tail );
assertFalse( find( repeatString( "b", 16 ), redHexTail ) > 0, "H-02: redacts 64-char v1 hex even when followed by non-hex alnum" );

// Explicit custom secret encoded via \u00XX and %XX
redCustom = problemDetails.redactSecrets( "Header \u0043ustomSecretValue99 and %43ustomSecretValue99", [ "CustomSecretValue99" ] );
assertEqualsExact( "Header [REDACTED] and [REDACTED]", redCustom, "redacts encoded explicit caller secret" );

// redactAndTruncate never splits [REDACTED] or UTF-16 surrogate pairs
truncInput = "Err sk_test_secret123 tail message";
for ( maxC = 1; maxC <= 35; maxC++ ) {
	tOut = problemDetails.redactAndTruncate( truncInput, maxC );
	assertTrue( len( tOut ) <= maxC, "redactAndTruncate respects maxChars=" & maxC );
	assertFalse( problemDetails.containsUnpairedSurrogate( tOut ), "no unpaired surrogate at maxChars=" & maxC );
	stripped = replace( tOut, "[REDACTED]", "", "all" );
	assertFalse( find( "[R", stripped ) > 0 || find( "REDACTED", stripped ) > 0, "never splits [REDACTED] at maxChars=" & maxC );
}

emojiPair = chr( 55357 ) & chr( 56832 ); // U+1F600 grinning face surrogate pair
emojiInput = "Hi " & emojiPair & emojiPair & emojiPair & " world";
for ( eMax = 1; eMax <= len( emojiInput ) + 2; eMax++ ) {
	eOut = problemDetails.redactAndTruncate( emojiInput, eMax );
	assertTrue( len( eOut ) <= eMax, "emoji truncation respects maxChars=" & eMax );
	assertFalse( problemDetails.containsUnpairedSurrogate( eOut ), "never splits UTF-16 surrogate pair at maxChars=" & eMax );
}

// ANSI and control character scrubbing
ansiInput = chr( 27 ) & "[31mAlert" & chr( 27 ) & "[0m" & chr( 13 ) & chr( 10 ) & "line2" & chr( 8232 ) & "line3";
assertEqualsExact( "Alert  line2 line3", problemDetails.redactAndTruncate( ansiInput, 64 ), "scrubs ANSI CSI and Unicode line separators" );

// Linear-time O(N) check on large adversarial input
hostileSb = createObject( "java", "java.lang.StringBuilder" ).init( javaCast( "int", 60000 ) );
for ( hIdx = 1; hIdx <= 1000; hIdx++ ) {
	hostileSb.append( "HMAC-SHA256 pk_test_a" ).append( javaCast( "string", hIdx ) )
		.append( ":sig" ).append( javaCast( "string", hIdx ) )
		.append( " v1=0123456789abcdef0123 " );
}
tStart = getTickCount();
hostileRedacted = problemDetails.redactSecrets( hostileSb.toString() );
tElapsed = getTickCount() - tStart;
assertFalse( find( "pk_test_a", hostileRedacted ) > 0, "large adversarial input fully redacted" );
assertTrue( tElapsed < 10000, "linear-time O(N) redaction completed in " & tElapsed & "ms" );

// =============================================================================
// 6. CANON METADATA INVARIANTS & ModuleConfig.cfc TESTS
// =============================================================================
assertEqualsExact( "https://api.paymos.io", catalog.API_BASE_URL, "canonical API_BASE_URL" );
assertEqualsExact( "custodial", catalog.CUSTODIAL_MODEL, "custodial model" );
assertEqualsExact( "1.0", catalog.STANDARD_INCOMING_FEE_PERCENT, "1.0% standard incoming fee" );
assertEqualsExact( "0.3", catalog.HIGH_VOLUME_INCOMING_FEE_PERCENT, "0.3% high-volume incoming fee" );
assertEqualsExact( "0", catalog.WITHDRAWAL_COMMISSION_PERCENT, "zero Paymos withdrawal commission" );

// 4 stablecoins strictly separate from gold-backed XAUT
assertNumericEquals( 4, arrayLen( catalog.getStablecoins() ), "exactly 4 stablecoins" );
assertNumericEquals( 1, arrayLen( catalog.getGoldBackedAssets() ), "exactly 1 gold-backed asset" );
assertNumericEquals( 5, arrayLen( catalog.getSupportedAssets() ), "exactly 5 supported crypto assets" );
for ( sc in [ "USDT", "USDC", "USD1", "DAI" ] ) {
	assertTrue( catalog.isStablecoin( sc ), sc & " is a stablecoin" );
	assertFalse( catalog.isGoldBackedAsset( sc ), sc & " is not gold-backed" );
	assertNumericEquals( 2, catalog.getCurrencyDecimals( sc ), sc & " has 2 decimal places" );
}
assertFalse( catalog.isStablecoin( "XAUT" ), "XAUT is NEVER a stablecoin" );
assertTrue( catalog.isGoldBackedAsset( "XAUT" ), "XAUT is gold-backed" );
assertTrue( catalog.isCryptoAsset( "XAUT" ), "XAUT is a supported crypto asset" );
assertNumericEquals( 6, catalog.getCurrencyDecimals( "XAUT" ), "XAUT has 6 decimal places" );

// 13 invoice deposit networks vs 11 Payment Channel & withdrawal networks (NEAR, SUI deposit-only)
assertNumericEquals( 13, arrayLen( catalog.getInvoiceDepositNetworks() ), "13 invoice deposit networks" );
assertNumericEquals( 11, arrayLen( catalog.getPaymentChannelNetworks() ), "11 Payment Channel networks" );
assertNumericEquals( 11, arrayLen( catalog.getWithdrawalNetworks() ), "11 withdrawal networks" );
assertNumericEquals( 2, arrayLen( catalog.getDepositOnlyNetworks() ), "2 deposit-only networks" );
for ( depOnly in [ "NEAR", "SUI" ] ) {
	assertTrue( catalog.isInvoiceDepositNetwork( depOnly ), depOnly & " supports invoice deposits" );
	assertTrue( catalog.isDepositOnlyNetwork( depOnly ), depOnly & " is deposit-only" );
	assertFalse( catalog.isPaymentChannelNetwork( depOnly ), depOnly & " excluded from Payment Channels" );
	assertFalse( catalog.isWithdrawalNetwork( depOnly ), depOnly & " excluded from withdrawals" );
}
assertTrue( catalog.isWithdrawalNetwork( "PLASMA" ), "PLASMA supports withdrawals" );
assertTrue( catalog.isWithdrawalNetwork( "TON" ), "TON supports withdrawals" );

// All 45 ISO 4217 fiats (4 at 0dp, 2 at 3dp, 39 at 2dp)
fiats = catalog.getFiatCurrencies();
assertNumericEquals( 45, structCount( fiats ), "exactly 45 ISO 4217 fiat currencies" );
zeroDpCount = 0;
twoDpCount = 0;
threeDpCount = 0;
for ( fc in fiats ) {
	if ( fiats[ fc ] == 0 ) {
		zeroDpCount++;
	} else if ( fiats[ fc ] == 2 ) {
		twoDpCount++;
	} else if ( fiats[ fc ] == 3 ) {
		threeDpCount++;
	}
}
assertNumericEquals( 4, zeroDpCount, "4 zero-decimal fiats (JPY, KRW, VND, CLP)" );
assertNumericEquals( 2, threeDpCount, "2 three-decimal fiats (BHD, KWD)" );
assertNumericEquals( 39, twoDpCount, "39 two-decimal fiats" );
assertEqualsExact( "1000 JPY", catalog.formatInvoiceAmount( "1000", "JPY" ), "formatInvoiceAmount 0dp JPY" );
assertEqualsExact( "1.500 KWD", catalog.formatInvoiceAmount( "1.5", "KWD" ), "formatInvoiceAmount 3dp KWD" );
assertEqualsExact( "47.00 USD", catalog.formatInvoiceAmount( "47", "USD" ), "formatInvoiceAmount 2dp USD" );
assertEqualsExact( "0.250000 XAUT", catalog.formatInvoiceAmount( "0.25", "XAUT" ), "formatInvoiceAmount 6dp XAUT" );
assertThrows( function() { catalog.validateInvoiceAmount( "10.5", "JPY" ); }, "rejects decimals on 0dp JPY" );
assertThrows( function() { catalog.validateInvoiceAmount( "010.00", "USD" ); }, "rejects leading zero amount" );
assertThrows( function() { catalog.validateInvoiceAmount( "0", "USD" ); }, "rejects zero amount" );

// Exact 9 InvoiceStatus and 18 webhook events
assertNumericEquals( 9, arrayLen( catalog.getInvoiceStatuses() ), "exactly 9 InvoiceStatus values" );
assertTrue( catalog.parseInvoiceStatus( "paid" )[ "paid" ], "paid status isPaid" );
assertTrue( catalog.parseInvoiceStatus( "paid_over" )[ "paid" ], "paid_over status isPaid" );
assertFalse( catalog.parseInvoiceStatus( "confirming" )[ "terminal" ], "confirming is non-terminal" );
assertTrue( catalog.parseInvoiceStatus( "cancelled" )[ "terminal" ], "cancelled is terminal" );

assertNumericEquals( 18, arrayLen( catalog.getWebhookEvents() ), "exactly 18 canonical webhook events" );
assertNumericEquals( 9, arrayLen( catalog.getInvoiceWebhookEvents() ), "9 invoice webhook events" );
assertNumericEquals( 6, arrayLen( catalog.getWithdrawalWebhookEvents() ), "6 withdrawal webhook events" );
assertNumericEquals( 3, arrayLen( catalog.getPaymentChannelWebhookEvents() ), "3 payment channel webhook events" );
assertTrue( catalog.isWebhookEventType( "invoice.paid_late" ), "invoice.paid_late is canonical" );
assertTrue( catalog.isWebhookEventType( "withdrawal.completion_rewound" ), "withdrawal.completion_rewound is canonical" );
assertTrue( catalog.isWebhookEventType( "payment_channel.deposit.reorged" ), "payment_channel.deposit.reorged is canonical" );
assertFalse( catalog.isWebhookEventType( "INVOICE.PAID" ), "webhook event types are strictly lowercase" );

// H-08: Full withdrawal decimal precision (USDT/USDC/XAUT up to 6dp; USD1/DAI up to 18dp)
assertEqualsExact( "10.123456", catalog.validateWithdrawalAmount( "10.123456", "USDT" ), "H-08: USDT withdrawal allows 6dp" );
assertEqualsExact( "1.123456789012345678", catalog.validateWithdrawalAmount( "1.123456789012345678", "DAI" ), "H-08: DAI withdrawal allows 18dp" );
assertThrows( function() { catalog.validateWithdrawalAmount( "10.1234567", "USDT" ); }, "H-08: USDT withdrawal rejects 7dp" );
assertThrows( function() { catalog.validateWithdrawalAmount( "10.00", "USD" ); }, "H-08: withdrawal validation rejects fiat USD" );

// ModuleConfig standalone & mock WireBox binder check
modCfg = createObject( "component", "paymosSdk.ModuleConfig" );
assertEqualsExact( "paymos", modCfg.modelNamespace, "ModuleConfig modelNamespace == paymos" );
assertEqualsExact( "paymos", modCfg.cfmapping, "M-03: ModuleConfig cfmapping == paymos (valid CFML identifier)" );
defaultSettings = modCfg.configure();
assertNumericEquals( 30, defaultSettings[ "timeoutSeconds" ], "ModuleConfig configure() default timeoutSeconds" );
modCfg.onLoad(); // Safe no-op without ColdBox binder
assertTrue( true, "ModuleConfig onLoad() safe standalone without ColdBox" );

// Verify ModuleConfig.onLoad() maps all 6 @paymos singletons and wires WebhookVerifier defaults
mockBinder = createObject( "component", "paymosSdk.tests.MockBinder" ).init();
modCfgForWireBox = createObject( "component", "paymosSdk.ModuleConfig" );
modCfgForWireBox.configure();
modCfgForWireBox.onLoad( mockBinder );
wbMappings = mockBinder.getMappings();
for ( aliasName in [ "PaymosCatalog@paymos", "CheckoutUrl@paymos", "PaymosSigner@paymos", "WebhookVerifier@paymos", "ProblemDetails@paymos", "PaymosClient@paymos" ] ) {
	assertTrue( structKeyExists( wbMappings, aliasName ), "ModuleConfig registers " & aliasName );
	assertTrue( wbMappings[ aliasName ][ "singleton" ], aliasName & " registered as singleton" );
}
assertTrue( structKeyExists( wbMappings[ "WebhookVerifier@paymos" ][ "initArgs" ], "defaultSecret" ), "M-04: ModuleConfig wires defaultSecret into WebhookVerifier@paymos" );
assertTrue( structKeyExists( wbMappings[ "WebhookVerifier@paymos" ][ "initArgs" ], "defaultPreviousSecret" ), "M-04: ModuleConfig wires defaultPreviousSecret into WebhookVerifier@paymos" );

// =============================================================================
// 7. REAL LOOPBACK HTTP SERVER INTEGRATION TESTS (PaymosClient)
// =============================================================================
// Uses zero-dependency pure-CFML java.net.ServerSocket bound strictly to 127.0.0.1:0!
observed = {
	"timeHadAuth"      : false,
	"timeHadTimestamp" : false,
	"lastAuth"         : "",
	"lastTimestamp"    : "",
	"lastQuery"        : "",
	"lastBody"         : "",
	"timeMode"         : "ok"
};

mockServer = createObject( "component", "paymosSdk.tests.LoopbackServer" ).init( observed );
port = mockServer.start();
loopbackOrigin = "http://127.0.0.1:" & port;

try {
	// Anonymous client calling unsigned GET /v1/time
	anonClient = createObject( "component", "paymosSdk.models.PaymosClient" ).init(
		baseUrl           = loopbackOrigin,
		allowLoopbackHttp = true,
		maxRetries        = 0
	);
	tRes = anonClient.getServerTime();
	assertNumericEquals( 1700000123, tRes[ "server_time" ], "loopback GET /v1/time parses server_time" );
	assertFalse( observed[ "timeHadAuth" ], "unsigned GET /v1/time sends ZERO Authorization header" );
	assertFalse( observed[ "timeHadTimestamp" ], "unsigned GET /v1/time sends ZERO X-Request-Timestamp header" );

	// Authenticated pk_test_* client ALSO sends ZERO auth headers on GET /v1/time
	pkClient = createObject( "component", "paymosSdk.models.PaymosClient" ).init(
		apiKey            = "pk_test_loopback1",
		apiSecret         = "sk_test_loopbacksecret1",
		baseUrl           = loopbackOrigin,
		allowLoopbackHttp = true,
		maxRetries        = 0
	);
	assertTrue( pkClient.isSandbox(), "pk_test_* client isSandbox == true" );
	assertFalse( find( "sk_test_loopbacksecret1", pkClient.getSafeSummary() ) > 0, "getSafeSummary omits apiSecret" );
	observed[ "timeHadAuth" ] = false;
	observed[ "timeHadTimestamp" ] = false;
	tRes2 = pkClient.getServerTime();
	assertNumericEquals( 1700000123, tRes2[ "server_time" ], "pk client GET /v1/time succeeds" );
	assertFalse( observed[ "timeHadAuth" ], "pk client GET /v1/time still sends ZERO Authorization header" );
	assertFalse( observed[ "timeHadTimestamp" ], "pk client GET /v1/time still sends ZERO X-Request-Timestamp header" );

	// GET /v1/time rejects redirect (Redirect.NEVER), out-of-bounds server_time, string server_time, oversized body
	observed[ "timeMode" ] = "redirect";
	assertThrows( function() { anonClient.getServerTime(); }, "GET /v1/time fails closed on HTTP 302 redirect", "Paymos.TransportError" );

	observed[ "timeMode" ] = "oob";
	assertThrows( function() { anonClient.getServerTime(); }, "GET /v1/time rejects out-of-bounds server_time", "Paymos.TransportError" );

	observed[ "timeMode" ] = "string";
	assertThrows( function() { anonClient.getServerTime(); }, "GET /v1/time rejects string server_time", "Paymos.TransportError" );

	observed[ "timeMode" ] = "oversized";
	assertThrows( function() { anonClient.getServerTime(); }, "GET /v1/time enforces 16 KiB response cap", "Paymos.TransportError" );

	// H-05: Slowloris mid-body stall aborts within total wall-clock timeoutSeconds
	observed[ "timeMode" ] = "slowloris";
	slowClient = createObject( "component", "paymosSdk.models.PaymosClient" ).init(
		baseUrl           = loopbackOrigin,
		allowLoopbackHttp = true,
		timeoutSeconds    = 1,
		maxRetries        = 0
	);
	slowStart = getTickCount();
	slowErrMsg = "";
	try {
		slowClient.getServerTime();
	} catch ( Paymos.TransportError slowEx ) {
		slowErrMsg = slowEx.message;
	}
	slowElapsed = getTickCount() - slowStart;
	assertEqualsExact( "Paymos API request timed out.", slowErrMsg, "H-05: Slowloris body stall classified as timeout" );
	assertTrue( slowElapsed < 3200, "H-05: Slowloris aborted within hard deadline (" & slowElapsed & "ms)" );
	observed[ "timeMode" ] = "ok";

	// M-01: Unwrap InvocationTargetException -> ConnectException classification
	deadClient = createObject( "component", "paymosSdk.models.PaymosClient" ).init(
		baseUrl           = "http://127.0.0.1:1",
		allowLoopbackHttp = true,
		timeoutSeconds    = 2,
		maxRetries        = 0
	);
	deadErrMsg = "";
	try {
		deadClient.getServerTime();
	} catch ( Paymos.TransportError deadEx ) {
		deadErrMsg = deadEx.message;
	}
	assertEqualsExact( "Unable to connect to Paymos API.", deadErrMsg, "M-01: InvocationTargetException unwrapped to ConnectException" );

	// H-06: createInvoice strictly rejects unknown/fabricated fields
	assertThrows(
		function() {
			pkClient.createInvoice( {
				"project_id": "prj_1", "amount": "10.00", "currency": "USD", "external_order_id": "ord-unknown",
				"callback_url": "https://evil.example.com/hook"
			} );
		},
		"H-06: createInvoice rejects unknown field callback_url",
		"Paymos.ValidationError"
	);
	assertThrows(
		function() {
			pkClient.createInvoice( {
				"project_id": "prj_1", "amount": "10.00", "currency": "USD", "external_order_id": "ord-desc",
				"description": "Not in CreateInvoiceRequest"
			} );
		},
		"H-06: createInvoice rejects unknown field description",
		"Paymos.ValidationError"
	);

	// Signed POST /v1/invoices with products & verified HMAC signature
	invCreated = pkClient.createInvoice( {
		"project_id"        : "prj_1",
		"amount"            : "47.00",
		"currency"          : "USD",
		"external_order_id" : "order-cfml-1",
		"products"          : [
			{ "title": "Studio Pro", "description": "One-month access", "quantity": 2, "unit_amount": "24.50" }
		]
	}, "idem-1" );
	assertEqualsExact( "inv_loop_1", invCreated[ "invoice_id" ], "POST /v1/invoices returns invoice_id" );
	assertTrue( find( '"amount":"47.00"', observed[ "lastBody" ] ) > 0, "POST /v1/invoices serializes amount as JSON string" );
	assertTrue( find( '"quantity":2', observed[ "lastBody" ] ) > 0, "POST /v1/invoices serializes quantity as JSON integer" );
	// Independently verify the HMAC header received by the loopback server!
	expectedInvAuth = signer.authorizationHeader(
		"pk_test_loopback1",
		"sk_test_loopbacksecret1",
		observed[ "lastTimestamp" ],
		"POST",
		"/v1/invoices",
		"",
		observed[ "lastBody" ]
	);
	assertEqualsExact( expectedInvAuth, observed[ "lastAuth" ], "loopback POST /v1/invoices HMAC matches canonical signer" );

	// GET /v1/invoices/{id} & POST /v1/invoices/{id}/cancel (C-06: reason required 1..500 chars) & GET /v1/invoices
	invGot = pkClient.getInvoice( "inv_loop_1" );
	assertEqualsExact( "inv_loop_1", invGot[ "invoice_id" ], "GET /v1/invoices/{id} succeeds" );
	assertThrows(
		function() { pkClient.cancelInvoice( "inv_loop_1", "   " ); },
		"C-06: cancelInvoice rejects blank reason",
		"Paymos.ValidationError"
	);
	invCancelled = pkClient.cancelInvoice( "inv_loop_1", "Customer changed mind" );
	assertEqualsExact( "cancelled", invCancelled[ "status" ], "POST /v1/invoices/{id}/cancel succeeds with reason" );
	assertTrue( find( '"reason":"Customer changed mind"', observed[ "lastBody" ] ) > 0, "C-06: cancelInvoice sends JSON reason body" );
	invListed = pkClient.listInvoices( { "status": [ "paid_over", "paid" ], "limit": "50", "project_id": "prj/a" } );
	assertEqualsExact( "limit=50&project_id=prj%2Fa&status=paid&status=paid_over", observed[ "lastQuery" ], "GET /v1/invoices sends canonical RFC 3986 sorted query" );
	assertTrue( isArray( invListed[ "items" ] ), "GET /v1/invoices returns items array" );

	// Malicious payment_url returned by upstream fails closed
	assertThrows( function() { pkClient.getInvoice( "inv_evil_url" ); }, "GET /v1/invoices/{id} rejects non-allowlisted payment_url", "Paymos.ValidationError" );

	// API 400 error leaking active secret is redacted fail-closed
	apiErrMsg = "";
	try {
		pkClient.getInvoice( "inv_leak_secret" );
	} catch ( Paymos.ApiError apiEx ) {
		apiErrMsg = apiEx.message & " | " & apiEx.detail;
	}
	assertTrue( len( apiErrMsg ) > 0, "API 400 throws Paymos.ApiError" );
	assertFalse( find( "sk_test_loopbacksecret1", apiErrMsg ) > 0, "API error redacts active apiSecret" );
	assertFalse( find( "pk_test_loopback1", apiErrMsg ) > 0, "API error redacts active apiKey" );

	// H-07: POST /v1/payment-channels accepts ONLY project_id and external_id (rejects fabricated network)
	chRes = pkClient.createPaymentChannel( { "project_id": "prj_1", "external_id": "cust-1" } );
	assertEqualsExact( "pch_loop_1", chRes[ "id" ], "H-07: POST /v1/payment-channels succeeds with project_id & external_id" );
	assertThrows(
		function() { pkClient.createPaymentChannel( { "project_id": "prj_1", "external_id": "cust-1", "network": "TON" } ); },
		"H-07: POST /v1/payment-channels rejects fabricated network field",
		"Paymos.ValidationError"
	);
	// L-05: POST /v1/refunds requires inv_* prefix on invoice_id and rejects server-calculated override fields
	refRes = pkClient.createRefund( { "invoice_id": "inv_loop_1", "mode": "full", "external_order_id": "ref-1" } );
	assertEqualsExact( "wdr_ref_1", refRes[ "withdrawal_id" ], "POST /v1/refunds succeeds" );
	assertThrows(
		function() { pkClient.createRefund( { "invoice_id": "bad_123", "mode": "full", "external_order_id": "ref-bad-prefix" } ); },
		"L-05: POST /v1/refunds rejects invoice_id without inv_ prefix",
		"Paymos.ValidationError"
	);
	for ( badRefField in [ "amount", "currency", "network", "destination_address", "address", "parts" ] ) {
		badRef = { "invoice_id": "inv_loop_1", "mode": "full", "external_order_id": "ref-bad" };
		badRef[ badRefField ] = "10.00";
		assertThrows( function() { pkClient.createRefund( badRef ); }, "POST /v1/refunds rejects server-calculated field: " & badRefField );
	}

	// Payment key pk_* refused on getBalances() and createWithdrawal()
	assertThrows( function() { pkClient.getBalances(); }, "PaymosClient refuses pk_* on getBalances()", "Paymos.PermissionError" );
	assertThrows(
		function() {
			pkClient.createWithdrawal( {
				"destination_address": "T123", "currency": "USDT", "network": "TRC20", "amount": "10.00", "external_order_id": "w-1"
			} );
		},
		"PaymosClient refuses pk_* on createWithdrawal()",
		"Paymos.PermissionError"
	);

	// Payout key rk_test_* succeeds on getBalances() & createWithdrawal(), refuses payment endpoints & deposit-only SUI
	rkClient = createObject( "component", "paymosSdk.models.PaymosClient" ).init(
		apiKey            = "rk_test_loopback2",
		apiSecret         = "sk_test_loopbacksecret2",
		baseUrl           = loopbackOrigin,
		allowLoopbackHttp = true,
		maxRetries        = 0
	);
	balances = rkClient.getBalances();
	assertTrue( isArray( balances ) && arrayLen( balances ) == 1, "GET /v1/balances returns array with rk_*" );
	// H-08: POST /v1/withdrawals accepts full token precision (6dp USDT: 10.123456)
	wdrRes = rkClient.createWithdrawal( {
		"destination_address": "UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA",
		"currency": "USDT",
		"network": "TON",
		"amount": "10.123456",
		"external_order_id": "wdr-cfml-1"
	} );
	assertEqualsExact( "wdr_loop_1", wdrRes[ "withdrawal_id" ], "POST /v1/withdrawals succeeds with rk_*" );
	assertEqualsExact( "10.123456", wdrRes[ "amount" ], "H-08: POST /v1/withdrawals accepts 6dp USDT amount 10.123456" );
	assertThrows(
		function() {
			rkClient.createWithdrawal( {
				"destination_address": "0xabc", "currency": "USDT", "network": "SUI", "amount": "10.00", "external_order_id": "wdr-sui"
			} );
		},
		"POST /v1/withdrawals rejects deposit-only SUI"
	);
	assertThrows( function() { rkClient.getInvoice( "inv_loop_1" ); }, "PaymosClient refuses rk_* on getInvoice()", "Paymos.PermissionError" );
} finally {
	mockServer.stop();
}

// =============================================================================
// Summary & Process Exit Code
// =============================================================================
writeOutput( "============================================================" & chr( 10 ) );
writeOutput( "Paymos CFML / BoxLang SDK Test Suite" & chr( 10 ) );
writeOutput( "Passed: " & stats.passed & " | Failed: " & stats.failed & chr( 10 ) );
writeOutput( "============================================================" & chr( 10 ) );

if ( stats.failed > 0 ) {
	for ( f in stats.failures ) {
		writeOutput( f & chr( 10 ) );
	}
	createObject( "java", "java.lang.System" ).exit( javaCast( "int", 1 ) );
}
</cfscript>
