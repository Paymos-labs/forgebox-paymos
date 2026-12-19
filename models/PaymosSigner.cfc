/**
 * Canonical Paymos Merchant API v1 HMAC-SHA256 request signer, RFC 3986 encode-before-sort
 * query canonicalizer, and strict credential-pair validator.
 *
 * Implements the exact Paymos wire contract:
 *   - Authorization: HMAC-SHA256 {api_key}:{base64_hmac_sha256}
 *   - X-Request-Timestamp: {unix_seconds}
 *   - Canonical string: {timestamp}\n{UPPERCASE_METHOD}\n{path}\n{query}\n{body_hash}
 *   - body_hash: lowercase hex SHA-256 of exact UTF-8 body bytes, or "" when empty (NEVER sha256(""))
 *   - Exact lowercase credential pairing:
 *       pk_live_* / rk_live_* with sk_live_*
 *       pk_test_* / rk_test_* with sk_test_*
 *   - Refuses Payment keys (pk_*) on /v1/balances (and /v1/withdrawals)
 */
component output="false" {

	this.HMAC_ALGORITHM        = "HmacSHA256";
	this.MAX_CREDENTIAL_LENGTH = 256;

	public any function init( any catalog = "", any problemDetails = "", any checkoutUrl = "" ) {
		variables.catalog = isObject( arguments.catalog ) ? arguments.catalog : new PaymosCatalog();
		variables.problemDetails = isObject( arguments.problemDetails ) ? arguments.problemDetails : new ProblemDetails( variables.catalog );
		variables.checkoutUrl = isObject( arguments.checkoutUrl ) ? arguments.checkoutUrl : new CheckoutUrl( variables.catalog, variables.problemDetails );

		variables.jMac = createObject( "java", "javax.crypto.Mac" );
		variables.jSecretKeySpec = createObject( "java", "javax.crypto.spec.SecretKeySpec" );
		variables.jMessageDigest = createObject( "java", "java.security.MessageDigest" );
		variables.jBase64 = createObject( "java", "java.util.Base64" );
		variables.jStandardCharsets = createObject( "java", "java.nio.charset.StandardCharsets" );
		variables.jPattern = createObject( "java", "java.util.regex.Pattern" );
		variables.jLong = createObject( "java", "java.lang.Long" );

		variables.apiKeyPattern = variables.jPattern.compile( "\A(?:pk_live_|pk_test_|rk_live_|rk_test_)[A-Za-z0-9_-]+\z" );
		variables.apiSecretPattern = variables.jPattern.compile( "\A(?:sk_live_|sk_test_)[\x21-\x7E]+\z" );
		variables.asciiMethodPattern = variables.jPattern.compile( "\A[A-Za-z]+\z" );
		variables.encodedControlPattern = variables.jPattern.compile( "(?i)%(?:0[0-9a-f]|1[0-9a-f]|7f)" );
		return this;
	}

	/**
	 * Validates and classifies a Paymos Merchant API key using strict lowercase prefixes.
	 */
	public struct function classifyApiKey( required any apiKey ) {
		if ( isNull( arguments.apiKey ) || !isSimpleValue( arguments.apiKey ) ) {
			throw( type = "Paymos.ConfigurationError", message = "API key is required." );
		}
		var s = javaCast( "string", arguments.apiKey );
		if ( !len( s ) ) {
			throw( type = "Paymos.ConfigurationError", message = "API key is required." );
		}
		if ( len( s ) > this.MAX_CREDENTIAL_LENGTH ) {
			throw( type = "Paymos.ConfigurationError", message = "API key exceeds maximum allowed length." );
		}
		if ( variables.problemDetails.containsWhitespaceOrControl( s )
			|| !variables.checkoutUrl.isPrintableAsciiOnly( s )
			|| find( ":", s ) > 0 ) {
			throw(
				type = "Paymos.ConfigurationError",
				message = "API key must contain printable ASCII characters without ':', whitespace, or control characters."
			);
		}
		if ( len( s ) >= 4 && compare( left( s, 4 ), "wgt_" ) == 0 ) {
			throw(
				type = "Paymos.ConfigurationError",
				message = "Widget keys (wgt_*) are public client keys and cannot sign Merchant API requests."
			);
		}
		if ( !variables.apiKeyPattern.matcher( s ).matches() ) {
			throw(
				type = "Paymos.ConfigurationError",
				message = "API key must use a strict lowercase prefix: pk_live_, pk_test_, rk_live_, or rk_test_."
			);
		}

		var role = ( compare( left( s, 3 ), "pk_" ) == 0 ) ? "payment" : "payout";
		var environment = ( compare( mid( s, 4, 5 ), "live_" ) == 0 ) ? "live" : "sandbox";
		var meta = structNew( "ordered" );
		meta[ "role" ] = role;
		meta[ "environment" ] = environment;
		meta[ "maskedKey" ] = variables.problemDetails.maskKey( s );
		return meta;
	}

	/**
	 * Validates a Paymos Merchant API signing secret (strict lowercase sk_live_* or sk_test_*).
	 * Returns "live" or "sandbox". Never echoes the secret value.
	 */
	public string function validateApiSecret( required any apiSecret ) {
		if ( isNull( arguments.apiSecret ) || !isSimpleValue( arguments.apiSecret ) ) {
			throw( type = "Paymos.ConfigurationError", message = "API secret is required." );
		}
		var s = javaCast( "string", arguments.apiSecret );
		if ( !len( s ) ) {
			throw( type = "Paymos.ConfigurationError", message = "API secret is required." );
		}
		if ( len( s ) > this.MAX_CREDENTIAL_LENGTH ) {
			throw( type = "Paymos.ConfigurationError", message = "API secret exceeds maximum allowed length." );
		}
		if ( variables.problemDetails.containsWhitespaceOrControl( s )
			|| variables.problemDetails.containsUnpairedSurrogate( s )
			|| !variables.checkoutUrl.isPrintableAsciiOnly( s ) ) {
			throw(
				type = "Paymos.ConfigurationError",
				message = "API secret must contain printable non-whitespace ASCII characters without control characters."
			);
		}
		if ( !variables.apiSecretPattern.matcher( s ).matches() ) {
			throw(
				type = "Paymos.ConfigurationError",
				message = "API secret must use a strict lowercase prefix: sk_live_ or sk_test_."
			);
		}
		return ( compare( left( s, 8 ), "sk_live_" ) == 0 ) ? "live" : "sandbox";
	}

	/**
	 * Validates a real Paymos credential pair (pk_live_* or rk_live_* with sk_live_*, or pk_test_* or rk_test_* with sk_test_*).
	 */
	public struct function validateCredentialPair( required any apiKey, required any apiSecret ) {
		var keyMeta = classifyApiKey( arguments.apiKey );
		var secretEnv = validateApiSecret( arguments.apiSecret );
		if ( compare( keyMeta[ "environment" ], secretEnv ) != 0 ) {
			throw(
				type = "Paymos.ConfigurationError",
				message = "API key and API secret environments must match (live with sk_live_, test with sk_test_)."
			);
		}
		return keyMeta;
	}

	/**
	 * Validates a strict positive 1..12-digit canonical Unix timestamp without leading zeros.
	 */
	public string function validateTimestamp( required any timestamp ) {
		if ( isNull( arguments.timestamp ) || !isSimpleValue( arguments.timestamp ) ) {
			throw( type = "Paymos.ValidationError", message = "Request timestamp must be a positive 1..12-digit Unix timestamp without leading zeros." );
		}
		var raw = "";
		var cls = arguments.timestamp.getClass().getName();
		if ( compare( cls, "java.lang.String" ) == 0 ) {
			raw = javaCast( "string", arguments.timestamp );
		} else if ( compare( cls, "java.lang.Boolean" ) == 0 ) {
			throw( type = "Paymos.ValidationError", message = "Request timestamp must be a positive 1..12-digit Unix timestamp without leading zeros." );
		} else {
			try {
				var bd = createObject( "java", "java.math.BigDecimal" ).init( javaCast( "string", arguments.timestamp.toString() ) );
				raw = javaCast( "string", variables.jLong.toString( bd.longValueExact() ) );
			} catch ( any ex ) {
				throw( type = "Paymos.ValidationError", message = "Request timestamp must be a positive 1..12-digit Unix timestamp without leading zeros." );
			}
		}
		if ( !isCanonicalPositiveTimestamp( raw ) ) {
			throw( type = "Paymos.ValidationError", message = "Request timestamp must be a positive 1..12-digit Unix timestamp without leading zeros." );
		}
		return raw;
	}

	/**
	 * Returns true iff value is a positive 1..12-digit ASCII Unix timestamp without leading zeros.
	 */
	public boolean function isCanonicalPositiveTimestamp( required any value ) {
		if ( isNull( arguments.value ) || !isSimpleValue( arguments.value ) ) {
			return false;
		}
		var s = javaCast( "string", arguments.value );
		var n = len( s );
		if ( n == 0 || n > 12 || compare( left( s, 1 ), "0" ) == 0 ) {
			return false;
		}
		for ( var i = 1; i <= n; i++ ) {
			var code = asc( mid( s, i, 1 ) );
			if ( code < 48 || code > 57 ) {
				return false;
			}
		}
		try {
			var parsed = variables.jLong.parseLong( s );
			return parsed > 0 && parsed <= variables.catalog.MAX_UNIX_TIMESTAMP;
		} catch ( any ex ) {
			return false;
		}
	}

	/**
	 * Computes canonical Paymos body_hash: lowercase hex SHA-256 of exact UTF-8 bytes,
	 * or EMPTY STRING "" when there is no body (NEVER sha256("") = e3b0c442...).
	 */
	public string function bodyHash( any body = "" ) {
		var bytes = normalizeBodyBytes( arguments.body );
		if ( arrayLen( bytes ) == 0 ) {
			return "";
		}
		var md = variables.jMessageDigest.getInstance( "SHA-256" );
		var digest = md.digest( bytes );
		return bytesToLowerHex( digest );
	}

	/**
	 * Builds a deterministic RFC 3986 query string using strict encode-before-sort ordering,
	 * including a leading '?' when non-empty. Repeated keys are supported via array values.
	 */
	public string function buildQuery( struct params = {} ) {
		if ( structIsEmpty( arguments.params ) ) {
			return "";
		}
		var pairs = [];
		for ( var key in arguments.params ) {
			var keyStr = javaCast( "string", key );
			if ( !len( trim( keyStr ) )
				|| variables.problemDetails.containsControlChar( keyStr )
				|| variables.problemDetails.containsUnpairedSurrogate( keyStr ) ) {
				throw(
					type = "Paymos.ValidationError",
					message = "Query parameter keys must be non-blank without control characters or unpaired surrogates."
				);
			}
			rejectEmbeddedCredentialPrefix( keyStr, "Query parameter key" );

			if ( isNull( arguments.params[ key ] ) ) {
				continue;
			}
			var rawVal = arguments.params[ key ];
			var encodedKey = variables.checkoutUrl.rfc3986Encode( keyStr );

			if ( isArray( rawVal ) ) {
				for ( var item in rawVal ) {
					if ( isNull( item ) ) {
						continue;
					}
					var itemStr = javaCast( "string", item );
					if ( variables.problemDetails.containsControlChar( itemStr )
						|| variables.problemDetails.containsUnpairedSurrogate( itemStr ) ) {
						throw(
							type = "Paymos.ValidationError",
							message = "Query parameter values must not contain control characters or unpaired surrogates."
						);
					}
					if ( len( itemStr ) ) {
						rejectEmbeddedCredentialPrefix( itemStr, "Query parameter value" );
						arrayAppend( pairs, { "key": encodedKey, "value": variables.checkoutUrl.rfc3986Encode( itemStr ) } );
					}
				}
			} else {
				var valStr = javaCast( "string", rawVal );
				if ( variables.problemDetails.containsControlChar( valStr )
					|| variables.problemDetails.containsUnpairedSurrogate( valStr ) ) {
					throw(
						type = "Paymos.ValidationError",
						message = "Query parameter values must not contain control characters or unpaired surrogates."
					);
				}
				if ( len( valStr ) ) {
					rejectEmbeddedCredentialPrefix( valStr, "Query parameter value" );
					arrayAppend( pairs, { "key": encodedKey, "value": variables.checkoutUrl.rfc3986Encode( valStr ) } );
				}
			}
		}

		if ( arrayLen( pairs ) == 0 ) {
			return "";
		}
		sortEncodedPairs( pairs );
		return joinEncodedPairs( pairs );
	}

	/**
	 * Validates and canonicalizes a raw query string (with or without leading '?') using
	 * strict RFC 3986 encode-before-sort ordering.
	 */
	public string function canonicalizeQuery( any rawQuery = "" ) {
		if ( isNull( arguments.rawQuery ) || !isSimpleValue( arguments.rawQuery ) ) {
			return "";
		}
		var s = javaCast( "string", arguments.rawQuery );
		if ( !len( s ) ) {
			return "";
		}
		if ( compare( s, "?" ) == 0 ) {
			throw( type = "Paymos.ValidationError", message = "Query string must not be a bare '?'." );
		}
		if ( !variables.checkoutUrl.isPrintableAsciiOnly( s ) || find( "##", s ) > 0 ) {
			throw(
				type = "Paymos.ValidationError",
				message = "Query string must contain printable ASCII without whitespace, controls, or '##'."
			);
		}
		var trimmed = ( compare( left( s, 1 ), "?" ) == 0 ) ? right( s, len( s ) - 1 ) : s;
		if ( !len( trimmed ) ) {
			throw( type = "Paymos.ValidationError", message = "Query string must not be a bare '?'." );
		}
		if ( find( "?", trimmed ) > 0 ) {
			throw( type = "Paymos.ValidationError", message = "Query string must not contain multiple '?' characters." );
		}
		var pairs = parseAndValidateQueryPairs( trimmed );
		sortEncodedPairs( pairs );
		return joinEncodedPairs( pairs );
	}

	/**
	 * Builds the exact canonical 5-line string signed by Paymos Merchant API requests:
	 *   {timestamp}\n{UPPERCASE_METHOD}\n{path}\n{query}\n{body_hash}
	 */
	public string function stringToSign(
		required any timestamp,
		required any method,
		required any path,
		any query = "",
		any body = ""
	) {
		var validTs = validateTimestamp( arguments.timestamp );
		if ( isNull( arguments.method ) || !isSimpleValue( arguments.method )
			|| !variables.asciiMethodPattern.matcher( javaCast( "string", arguments.method ) ).matches() ) {
			throw( type = "Paymos.ValidationError", message = "HTTP method must be a non-empty ASCII alphabetic token." );
		}
		var validPath = variables.checkoutUrl.validateApiPath( arguments.path );
		var safeQuery = isNull( arguments.query ) ? "" : javaCast( "string", arguments.query );
		if ( len( safeQuery ) ) {
			validateFormattedQuery( safeQuery );
		}
		var lf = chr( 10 );
		return validTs & lf
			& uCase( javaCast( "string", arguments.method ) ) & lf
			& validPath & lf
			& safeQuery & lf
			& bodyHash( arguments.body );
	}

	/**
	 * Computes a Base64-encoded HMAC-SHA256 signature over the canonical 5-line string.
	 */
	public string function sign( required any apiSecret, required any canonicalString ) {
		validateApiSecret( arguments.apiSecret );
		if ( isNull( arguments.canonicalString ) || !isSimpleValue( arguments.canonicalString ) ) {
			throw( type = "Paymos.ValidationError", message = "Canonical string is required." );
		}
		var canonical = javaCast( "string", arguments.canonicalString );
		if ( variables.problemDetails.containsUnpairedSurrogate( canonical ) ) {
			throw( type = "Paymos.ValidationError", message = "Canonical string must not contain unpaired UTF-16 surrogates." );
		}
		var secretBytes = javaCast( "string", arguments.apiSecret ).getBytes( variables.jStandardCharsets.UTF_8 );
		var mac = variables.jMac.getInstance( this.HMAC_ALGORITHM );
		mac.init( variables.jSecretKeySpec.init( secretBytes, this.HMAC_ALGORITHM ) );
		var sigBytes = mac.doFinal( canonical.getBytes( variables.jStandardCharsets.UTF_8 ) );
		return variables.jBase64.getEncoder().encodeToString( sigBytes );
	}

	/**
	 * Builds the full Authorization header value ("HMAC-SHA256 {api_key}:{base64}") after
	 * validating credential pairing, key-scope restrictions, and secret hygiene.
	 */
	public string function authorizationHeader(
		required any apiKey,
		required any apiSecret,
		required any timestamp,
		required any method,
		required any path,
		any query = "",
		any body = ""
	) {
		var keyMeta = validateCredentialPair( arguments.apiKey, arguments.apiSecret );
		var validPath = variables.checkoutUrl.validateApiPath( arguments.path );
		enforceEndpointKeyScope( keyMeta, validPath );
		var safeQuery = isNull( arguments.query ) ? "" : javaCast( "string", arguments.query );
		rejectActiveSecretInComponent( validPath, javaCast( "string", arguments.apiSecret ), "Request path" );
		rejectActiveSecretInComponent( safeQuery, javaCast( "string", arguments.apiSecret ), "Query string" );
		var canonical = stringToSign( arguments.timestamp, arguments.method, validPath, safeQuery, arguments.body );
		var sig = sign( arguments.apiSecret, canonical );
		return variables.catalog.AUTHORIZATION_SCHEME_PREFIX & javaCast( "string", arguments.apiKey ) & ":" & sig;
	}

	/**
	 * Signs a Paymos Merchant API v1 request and returns a structured signing bundle containing
	 * timestamp, bodyHash, stringToSign, signature, authorization, and headers map.
	 */
	public struct function signRequest(
		required any apiKey,
		required any apiSecret,
		required any method,
		required any path,
		any query = "",
		any body = "",
		any timestampSeconds
	) {
		var keyMeta = validateCredentialPair( arguments.apiKey, arguments.apiSecret );
		var validPath = variables.checkoutUrl.validateApiPath( arguments.path );
		enforceEndpointKeyScope( keyMeta, validPath );

		var effectiveTs = "";
		if ( !structKeyExists( arguments, "timestampSeconds" ) || isNull( arguments.timestampSeconds ) ) {
			effectiveTs = createObject( "java", "java.time.Instant" ).now().getEpochSecond();
		} else {
			effectiveTs = arguments.timestampSeconds;
		}
		var ts = validateTimestamp( effectiveTs );

		var secretStr = javaCast( "string", arguments.apiSecret );
		var canonicalQuery = "";
		if ( isStruct( arguments.query ) ) {
			rejectActiveSecretInParams( arguments.query, secretStr );
			canonicalQuery = buildQuery( arguments.query );
		} else if ( !isNull( arguments.query ) && isSimpleValue( arguments.query ) && len( arguments.query ) ) {
			rejectActiveSecretInComponent( javaCast( "string", arguments.query ), secretStr, "Query string" );
			canonicalQuery = canonicalizeQuery( arguments.query );
		}

		rejectActiveSecretInComponent( validPath, secretStr, "Request path" );
		rejectActiveSecretInComponent( canonicalQuery, secretStr, "Query string" );

		var hashVal = bodyHash( arguments.body );
		var canonical = stringToSign( ts, arguments.method, validPath, canonicalQuery, arguments.body );
		var sig = sign( secretStr, canonical );
		var auth = variables.catalog.AUTHORIZATION_SCHEME_PREFIX & javaCast( "string", arguments.apiKey ) & ":" & sig;

		var headers = structNew( "ordered" );
		headers[ variables.catalog.AUTHORIZATION_HEADER ] = auth;
		headers[ variables.catalog.REQUEST_TIMESTAMP_HEADER ] = ts;

		var result = structNew( "ordered" );
		result[ "timestamp" ] = ts;
		result[ "query" ] = canonicalQuery;
		result[ "bodyHash" ] = hashVal;
		result[ "stringToSign" ] = canonical;
		result[ "signature" ] = sig;
		result[ "authorization" ] = auth;
		result[ "headers" ] = headers;
		return result;
	}

	/**
	 * Returns a secret-free summary of a signed request safe for structured logs.
	 */
	public string function formatRedactedSummary( required struct signedRequest ) {
		return "SignedRequest[timestamp=" & arguments.signedRequest[ "timestamp" ]
			& ", bodyHash=" & arguments.signedRequest[ "bodyHash" ]
			& ", signature=[REDACTED], authorization=HMAC-SHA256 [REDACTED]]";
	}

	/**
	 * Converts a Java byte[] to exact lowercase hex string (Java 11+ compatible).
	 */
	public string function bytesToLowerHex( required any bytes ) {
		var hex = "0123456789abcdef";
		var n = arrayLen( arguments.bytes );
		var sb = createObject( "java", "java.lang.StringBuilder" ).init( javaCast( "int", n * 2 ) );
		for ( var i = 1; i <= n; i++ ) {
			var b = bitAnd( arguments.bytes[ i ], 255 );
			sb.append( mid( hex, bitSHRN( b, 4 ) + 1, 1 ) );
			sb.append( mid( hex, bitAnd( b, 15 ) + 1, 1 ) );
		}
		return sb.toString();
	}

	private void function enforceEndpointKeyScope( required struct keyMeta, required string path ) {
		var mp = variables.checkoutUrl.inspectMultiPass( arguments.path );
		if ( mp.exceededMaxPasses ) {
			throw( type = "Paymos.ValidationError", message = "API request path contains deeply nested percent-encoding." );
		}
		var role = arguments.keyMeta[ "role" ];
		var env = arguments.keyMeta[ "environment" ];

		for ( var candidate in mp.passes ) {
			var lowerPath = lCase( candidate );

			// 1. Anonymous GET /v1/time must never be signed with API credentials
			if ( matchesRoute( lowerPath, "/v1/time" ) ) {
				throw(
					type = "Paymos.PermissionError",
					message = "Endpoint /v1/time is anonymous and must not be signed with API credentials."
				);
			}

			// 2. Sandbox routes require Sandbox test credentials (*_test_*)
			if ( matchesRoute( lowerPath, "/v1/sandbox" ) && compare( env, "sandbox" ) != 0 ) {
				throw(
					type = "Paymos.PermissionError",
					message = "Sandbox endpoints (/v1/sandbox/...) require Sandbox test credentials (pk_test_* or rk_test_*)."
				);
			}

			// 3. Payout-only routes require Payout keys (rk_live_* / rk_test_*)
			var isPayoutRoute = matchesRoute( lowerPath, "/v1/balances" )
				|| matchesRoute( lowerPath, "/v1/withdrawals" )
				|| matchesRoute( lowerPath, "/v1/sandbox/withdrawals" );
			if ( isPayoutRoute && compare( role, "payout" ) != 0 ) {
				throw(
					type = "Paymos.PermissionError",
					message = "Payment keys (pk_*) are not permitted on " & arguments.path & "; use a Payout key (rk_live_* or rk_test_*)."
				);
			}

			// 4. Payment-only routes require Payment keys (pk_live_* / pk_test_*)
			var isPaymentRoute = matchesRoute( lowerPath, "/v1/invoices" )
				|| matchesRoute( lowerPath, "/v1/payment-channels" )
				|| matchesRoute( lowerPath, "/v1/payment-channel-deposits" )
				|| matchesRoute( lowerPath, "/v1/refunds" )
				|| matchesRoute( lowerPath, "/v1/sandbox/invoices" )
				|| matchesRoute( lowerPath, "/v1/sandbox/payment-channels" )
				|| matchesRoute( lowerPath, "/v1/sandbox/refunds" );
			if ( isPaymentRoute && compare( role, "payment" ) != 0 ) {
				throw(
					type = "Paymos.PermissionError",
					message = "Payout keys (rk_*) are not permitted on " & arguments.path & "; use a Payment key (pk_live_* or pk_test_*)."
				);
			}
		}
	}

	private boolean function matchesRoute( required string lowerPath, required string prefix ) {
		if ( compare( arguments.lowerPath, arguments.prefix ) == 0 ) {
			return true;
		}
		var pLen = len( arguments.prefix );
		return len( arguments.lowerPath ) > pLen
			&& compare( left( arguments.lowerPath, pLen + 1 ), arguments.prefix & "/" ) == 0;
	}

	private any function normalizeBodyBytes( required any body ) {
		if ( isNull( arguments.body ) ) {
			return javaCast( "string", "" ).getBytes( variables.jStandardCharsets.UTF_8 );
		}
		if ( isBinary( arguments.body ) ) {
			return arguments.body;
		}
		if ( !isSimpleValue( arguments.body ) ) {
			throw( type = "Paymos.ValidationError", message = "Request body must be a UTF-8 string or binary byte array." );
		}
		var s = javaCast( "string", arguments.body );
		if ( !len( s ) ) {
			return s.getBytes( variables.jStandardCharsets.UTF_8 );
		}
		if ( variables.problemDetails.containsUnpairedSurrogate( s ) ) {
			throw( type = "Paymos.ValidationError", message = "Request body must not contain unpaired UTF-16 surrogates." );
		}
		return s.getBytes( variables.jStandardCharsets.UTF_8 );
	}

	private void function validateFormattedQuery( required string query ) {
		if ( compare( left( arguments.query, 1 ), "?" ) != 0
			|| compare( arguments.query, "?" ) == 0
			|| !variables.checkoutUrl.isPrintableAsciiOnly( arguments.query )
			|| find( "##", arguments.query ) > 0
			|| find( "?", arguments.query, 2 ) > 0 ) {
			throw(
				type = "Paymos.ValidationError",
				message = "Non-empty query string must start with '?', contain valid key=value pairs, and omit '##' or duplicate '?'."
			);
		}
		var pairs = parseAndValidateQueryPairs( right( arguments.query, len( arguments.query ) - 1 ) );
		sortEncodedPairs( pairs );
		var canonical = joinEncodedPairs( pairs );
		if ( compare( arguments.query, canonical ) != 0 ) {
			throw(
				type = "Paymos.ValidationError",
				message = "Query string must be canonical RFC 3986 encoded and lexicographically sorted (use buildQuery or canonicalizeQuery)."
			);
		}
	}

	private array function parseAndValidateQueryPairs( required string rawWithoutQ ) {
		var parts = javaCast( "string", arguments.rawWithoutQ ).split( "&", javaCast( "int", -1 ) );
		var pairs = [];
		for ( var part in parts ) {
			var eq = find( "=", part );
			if ( eq < 2 || eq == len( part ) ) {
				throw( type = "Paymos.ValidationError", message = "Each query parameter must be formatted as key=value." );
			}
			var rawKey = left( part, eq - 1 );
			var rawVal = right( part, len( part ) - eq );
			if ( variables.checkoutUrl.hasMalformedPercentEscape( rawKey )
				|| variables.checkoutUrl.hasMalformedPercentEscape( rawVal )
				|| variables.encodedControlPattern.matcher( javaCast( "string", rawKey ) ).find()
				|| variables.encodedControlPattern.matcher( javaCast( "string", rawVal ) ).find() ) {
				throw( type = "Paymos.ValidationError", message = "Query string contains malformed or disallowed percent-encoding." );
			}
			var decKey = variables.checkoutUrl.decodePercentStrictUtf8( rawKey );
			var decVal = variables.checkoutUrl.decodePercentStrictUtf8( rawVal );
			if ( !len( decKey ) || !len( decVal )
				|| variables.problemDetails.containsControlChar( decKey )
				|| variables.problemDetails.containsControlChar( decVal ) ) {
				throw( type = "Paymos.ValidationError", message = "Query parameters must be non-empty without control characters." );
			}
			rejectEmbeddedCredentialPrefix( rawKey, "Query parameter key" );
			rejectEmbeddedCredentialPrefix( decKey, "Query parameter key" );
			rejectEmbeddedCredentialPrefix( rawVal, "Query parameter value" );
			rejectEmbeddedCredentialPrefix( decVal, "Query parameter value" );
			arrayAppend(
				pairs,
				{
					"key"   : variables.checkoutUrl.rfc3986Encode( decKey ),
					"value" : variables.checkoutUrl.rfc3986Encode( decVal )
				}
			);
		}
		return pairs;
	}

	private void function sortEncodedPairs( required array pairs ) {
		arraySort( arguments.pairs, function( a, b ) {
			var cmp = javaCast( "string", a.key ).compareTo( javaCast( "string", b.key ) );
			if ( cmp != 0 ) {
				return cmp < 0 ? -1 : 1;
			}
			var cmpVal = javaCast( "string", a.value ).compareTo( javaCast( "string", b.value ) );
			if ( cmpVal != 0 ) {
				return cmpVal < 0 ? -1 : 1;
			}
			return 0;
		} );
	}

	private string function joinEncodedPairs( required array pairs ) {
		var sb = createObject( "java", "java.lang.StringBuilder" ).init( "?" );
		var n = arrayLen( arguments.pairs );
		for ( var i = 1; i <= n; i++ ) {
			if ( i > 1 ) {
				sb.append( "&" );
			}
			sb.append( arguments.pairs[ i ].key ).append( "=" ).append( arguments.pairs[ i ].value );
		}
		return sb.toString();
	}

	private void function rejectEmbeddedCredentialPrefix( required string value, required string label ) {
		if ( !len( arguments.value ) ) {
			return;
		}
		var mp = variables.checkoutUrl.inspectMultiPass( arguments.value );
		if ( mp.exceededMaxPasses ) {
			throw( type = "Paymos.ValidationError", message = arguments.label & " contains deeply nested percent-encoding." );
		}
		for ( var pass in mp.passes ) {
			if ( variables.problemDetails.containsControlChar( pass ) ) {
				throw( type = "Paymos.ValidationError", message = arguments.label & " must not contain control characters." );
			}
			if ( variables.problemDetails.containsAnchoredSecretPrefix( pass ) ) {
				throw( type = "Paymos.ValidationError", message = arguments.label & " must not contain Paymos credential prefixes." );
			}
		}
	}

	private void function rejectActiveSecretInParams( required struct params, required string apiSecret ) {
		if ( structIsEmpty( arguments.params ) || !len( arguments.apiSecret ) ) {
			return;
		}
		for ( var key in arguments.params ) {
			rejectActiveSecretInComponent( javaCast( "string", key ), arguments.apiSecret, "Query parameter key" );
			if ( isNull( arguments.params[ key ] ) ) {
				continue;
			}
			var raw = arguments.params[ key ];
			if ( isArray( raw ) ) {
				for ( var item in raw ) {
					if ( !isNull( item ) ) {
						rejectActiveSecretInComponent( javaCast( "string", item ), arguments.apiSecret, "Query parameter value" );
					}
				}
			} else {
				rejectActiveSecretInComponent( javaCast( "string", raw ), arguments.apiSecret, "Query parameter value" );
			}
		}
	}

	private void function rejectActiveSecretInComponent( required string component, required string apiSecret, required string label ) {
		if ( !len( arguments.component ) || !len( arguments.apiSecret ) ) {
			return;
		}
		var secretBytes = javaCast( "string", arguments.apiSecret ).getBytes( variables.jStandardCharsets.UTF_8 );
		var encUpper = variables.checkoutUrl.rfc3986EncodeBytes( secretBytes, true );
		var encLower = variables.checkoutUrl.rfc3986EncodeBytes( secretBytes, false );
		if ( find( arguments.apiSecret, arguments.component ) > 0
			|| find( encUpper, arguments.component ) > 0
			|| find( encLower, arguments.component ) > 0 ) {
			throw( type = "Paymos.ValidationError", message = arguments.label & " must not contain the API signing secret." );
		}
		var mp = variables.checkoutUrl.inspectMultiPass( arguments.component );
		if ( mp.exceededMaxPasses ) {
			throw( type = "Paymos.ValidationError", message = arguments.label & " contains deeply nested percent-encoding." );
		}
		for ( var pass in mp.passes ) {
			if ( find( arguments.apiSecret, pass ) > 0 || find( encUpper, pass ) > 0 || find( encLower, pass ) > 0 ) {
				throw( type = "Paymos.ValidationError", message = arguments.label & " must not contain an encoded API signing secret." );
			}
		}
	}

}
