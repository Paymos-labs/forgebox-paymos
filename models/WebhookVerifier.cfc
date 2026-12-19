/**
 * Fail-closed offline constant-time verifier and test-header generator for Paymos
 * X-Webhook-Signature headers.
 *
 * Implements the exact Paymos webhook verification contract:
 *   - Header: strictly X-Webhook-Signature (t={unix},v1={64-lower-hex}[,v1=...]), rejecting
 *     non-canonical aliases and duplicate signature headers
 *   - Signing secrets: strict lowercase whsec_* prefix, supporting primary + optional rotated
 *     previousSecret (or list of up to 16 secrets)
 *   - Signed message: HMAC-SHA256(secret, "{t}.{raw_utf8_body}")
 *   - Constant-time java.security.MessageDigest.isEqual evaluated across ALL (secret, v1) pairs
 *     with ZERO early exit
 *   - Replay window strictly bounded to 0..86400 seconds (default 300s)
 *   - Bounded payload cap (1 MiB), header cap (4096 bytes), and max 16 v1 signatures
 */
component output="false" {

	this.WEBHOOK_SECRET_PREFIX = "whsec_";
	this.MAX_V1_SIGNATURES     = 16;
	this.MAX_SECRETS           = 16;
	this.MAX_SECRET_LENGTH     = 512;
	this.MAX_HEADER_BYTES      = 4096;
	this.MAX_PAYLOAD_BYTES     = 1048576;
	this.HMAC_ALGORITHM        = "HmacSHA256";

	public any function init(
		any catalog = "",
		any problemDetails = "",
		any checkoutUrl = "",
		any signer = "",
		string defaultSecret = "",
		string defaultPreviousSecret = ""
	) {
		variables.catalog = isObject( arguments.catalog ) ? arguments.catalog : new PaymosCatalog();
		variables.problemDetails = isObject( arguments.problemDetails ) ? arguments.problemDetails : new ProblemDetails( variables.catalog );
		variables.checkoutUrl = isObject( arguments.checkoutUrl ) ? arguments.checkoutUrl : new CheckoutUrl( variables.catalog, variables.problemDetails );
		variables.signer = isObject( arguments.signer ) ? arguments.signer : new PaymosSigner( variables.catalog, variables.problemDetails, variables.checkoutUrl );

		variables.jMac = createObject( "java", "javax.crypto.Mac" );
		variables.jSecretKeySpec = createObject( "java", "javax.crypto.spec.SecretKeySpec" );
		variables.jMessageDigest = createObject( "java", "java.security.MessageDigest" );
		variables.jStandardCharsets = createObject( "java", "java.nio.charset.StandardCharsets" );
		variables.jCodingErrorAction = createObject( "java", "java.nio.charset.CodingErrorAction" );
		variables.jByteBuffer = createObject( "java", "java.nio.ByteBuffer" );
		variables.jBigInteger = createObject( "java", "java.math.BigInteger" );
		variables.jLong = createObject( "java", "java.lang.Long" );
		variables.jInstant = createObject( "java", "java.time.Instant" );
		variables.jByteType = createObject( "java", "java.lang.Byte" ).TYPE;
		variables.jReflectArray = createObject( "java", "java.lang.reflect.Array" );
		variables.jPattern = createObject( "java", "java.util.regex.Pattern" );

		// Strict RFC 9110 HTTP token (tchar) pattern for header names (zero whitespace/controls)
		variables.rfc9110HeaderNamePattern = variables.jPattern.compile( "\A[!##$%&'*+\-.^_`|~0-9A-Za-z]+\z" );

		variables.defaultSecret = "";
		variables.defaultPreviousSecret = "";
		if ( len( arguments.defaultSecret ) ) {
			if ( !isValidSecret( arguments.defaultSecret ) ) {
				throw( type = "Paymos.ConfigurationError", message = "defaultSecret must be a valid whsec_* webhook signing secret." );
			}
			variables.defaultSecret = javaCast( "string", arguments.defaultSecret );
		}
		if ( len( arguments.defaultPreviousSecret ) ) {
			if ( !isValidSecret( arguments.defaultPreviousSecret ) ) {
				throw( type = "Paymos.ConfigurationError", message = "defaultPreviousSecret must be a valid whsec_* webhook signing secret." );
			}
			variables.defaultPreviousSecret = javaCast( "string", arguments.defaultPreviousSecret );
		}
		return this;
	}

	/**
	 * Verifies a Paymos X-Webhook-Signature header against primarySecret and optional rotated
	 * previousSecret in fail-closed constant time across ALL (secret, v1) pairs.
	 * Falls back to configured defaultSecret / defaultPreviousSecret when primarySecret is omitted.
	 */
	public struct function verify(
		any primarySecret = "",
		required any signatureHeader,
		required any rawBody,
		any previousSecret = "",
		any nowSeconds,
		any toleranceSeconds = 300
	) {
		var useDefaults = isNull( arguments.primarySecret )
			|| ( isSimpleValue( arguments.primarySecret ) && !len( javaCast( "string", arguments.primarySecret ) ) );
		var effectivePrimary = useDefaults ? variables.defaultSecret : arguments.primarySecret;

		if ( !isValidSecret( effectivePrimary ) ) {
			return failResult(
				"INVALID_SECRET",
				"A valid whsec_* webhook signing secret without whitespace or control characters is required."
			);
		}
		var secrets = [ javaCast( "string", effectivePrimary ) ];

		var prevProvided = structKeyExists( arguments, "previousSecret" ) && !isNull( arguments.previousSecret );
		if ( prevProvided ) {
			if ( !isSimpleValue( arguments.previousSecret ) ) {
				return failResult(
					"INVALID_SECRET",
					"previousSecret must be empty or a valid whsec_* secret string without whitespace or control characters."
				);
			}
			var prevStr = javaCast( "string", arguments.previousSecret );
			if ( len( prevStr ) ) {
				if ( !isValidSecret( prevStr ) ) {
					return failResult(
						"INVALID_SECRET",
						"previousSecret must be empty or a valid whsec_* secret without whitespace or control characters."
					);
				}
				arrayAppend( secrets, prevStr );
			} else if ( useDefaults && len( variables.defaultPreviousSecret ) ) {
				arrayAppend( secrets, variables.defaultPreviousSecret );
			}
		} else if ( useDefaults && len( variables.defaultPreviousSecret ) ) {
			arrayAppend( secrets, variables.defaultPreviousSecret );
		}

		var verifyArgs = {
			"secrets"          : secrets,
			"signatureHeader"  : arguments.signatureHeader,
			"rawBody"          : arguments.rawBody,
			"toleranceSeconds" : arguments.toleranceSeconds
		};
		if ( structKeyExists( arguments, "nowSeconds" ) && !isNull( arguments.nowSeconds ) ) {
			verifyArgs[ "nowSeconds" ] = arguments.nowSeconds;
		}
		return verifyWithSecrets( argumentCollection = verifyArgs );
	}

	/**
	 * Verifies a webhook from an HTTP headers struct (single string values or arrays of values),
	 * enforcing strict X-Webhook-Signature presence and rejecting malformed header names,
	 * duplicate headers, or forbidden aliases.
	 */
	public struct function verifyHeaders(
		required any headers,
		required any rawBody,
		any primarySecret = "",
		any previousSecret = "",
		any nowSeconds,
		any toleranceSeconds = 300
	) {
		var extracted = extractSignatureHeader( arguments.headers );
		if ( !extracted.ok ) {
			return failResult( extracted.reason, extracted.message );
		}
		var callArgs = {
			"primarySecret"    : arguments.primarySecret,
			"previousSecret"   : arguments.previousSecret,
			"signatureHeader"  : extracted.header,
			"rawBody"          : arguments.rawBody,
			"toleranceSeconds" : arguments.toleranceSeconds
		};
		if ( structKeyExists( arguments, "nowSeconds" ) && !isNull( arguments.nowSeconds ) ) {
			callArgs[ "nowSeconds" ] = arguments.nowSeconds;
		}
		return verify( argumentCollection = callArgs );
	}

	/**
	 * Verifies headers AND requires the payload to parse as a valid canonical Paymos webhook event JSON envelope.
	 */
	public struct function verifyHeadersAndParseEnvelope(
		required any headers,
		required any rawBody,
		any primarySecret = "",
		any previousSecret = "",
		any nowSeconds,
		any toleranceSeconds = 300
	) {
		var callArgs = {
			"headers"          : arguments.headers,
			"rawBody"          : arguments.rawBody,
			"primarySecret"    : arguments.primarySecret,
			"previousSecret"   : arguments.previousSecret,
			"toleranceSeconds" : arguments.toleranceSeconds
		};
		if ( structKeyExists( arguments, "nowSeconds" ) && !isNull( arguments.nowSeconds ) ) {
			callArgs[ "nowSeconds" ] = arguments.nowSeconds;
		}
		var res = verifyHeaders( argumentCollection = callArgs );
		if ( !res[ "valid" ] ) {
			return res;
		}
		if ( structIsEmpty( res[ "event" ] ) ) {
			return failResult(
				"INVALID_ENVELOPE",
				"Signature matched, but payload is not a valid Paymos webhook event JSON envelope.",
				res[ "timestamp" ]
			);
		}
		return res;
	}

	/**
	 * Verifies the signature AND requires the payload to parse as a valid canonical Paymos
	 * webhook event JSON envelope (event_id, event_type, version >= 1, occurred_at > 0, data struct).
	 */
	public struct function verifyAndParseEnvelope(
		any primarySecret = "",
		required any signatureHeader,
		required any rawBody,
		any previousSecret = "",
		any nowSeconds,
		any toleranceSeconds = 300
	) {
		var callArgs = {
			"primarySecret"    : arguments.primarySecret,
			"previousSecret"   : arguments.previousSecret,
			"signatureHeader"  : arguments.signatureHeader,
			"rawBody"          : arguments.rawBody,
			"toleranceSeconds" : arguments.toleranceSeconds
		};
		if ( structKeyExists( arguments, "nowSeconds" ) && !isNull( arguments.nowSeconds ) ) {
			callArgs[ "nowSeconds" ] = arguments.nowSeconds;
		}
		var res = verify( argumentCollection = callArgs );
		if ( !res[ "valid" ] ) {
			return res;
		}
		if ( structIsEmpty( res[ "event" ] ) ) {
			return failResult(
				"INVALID_ENVELOPE",
				"Signature matched, but payload is not a valid Paymos webhook event JSON envelope.",
				res[ "timestamp" ]
			);
		}
		return res;
	}

	/**
	 * Verifies a webhook against an array of candidate whsec_* secrets (1..16) in constant time
	 * across ALL (secret, v1) pairs with zero early exit.
	 */
	public struct function verifyWithSecrets(
		required array secrets,
		required any signatureHeader,
		required any rawBody,
		any nowSeconds,
		any toleranceSeconds = 300
	) {
		var secretCount = arrayLen( arguments.secrets );
		if ( secretCount == 0 ) {
			return failResult( "INVALID_SECRET", "At least one valid whsec_* webhook signing secret is required." );
		}
		if ( secretCount > this.MAX_SECRETS ) {
			return failResult( "TOO_MANY_SECRETS", "Too many webhook signing secrets configured (maximum " & this.MAX_SECRETS & ")." );
		}
		var secretBytesList = [];
		for ( var s in arguments.secrets ) {
			if ( !isValidSecret( s ) ) {
				return failResult(
					"INVALID_SECRET",
					"Every configured webhook signing secret must start with whsec_ without whitespace or control characters."
				);
			}
			arrayAppend( secretBytesList, javaCast( "string", s ).getBytes( variables.jStandardCharsets.UTF_8 ) );
		}

		// Validate current epoch clock (default to now ONLY when omitted/null; reject explicit 0/false)
		var nowVal = 0;
		if ( !structKeyExists( arguments, "nowSeconds" ) || isNull( arguments.nowSeconds ) ) {
			nowVal = variables.jInstant.now().getEpochSecond();
		} else {
			var nowInt = extractStrictLong( arguments.nowSeconds );
			if ( !nowInt.ok ) {
				return failResult( "INVALID_CLOCK", "Current epoch timestamp must be a positive 1..12-digit Unix timestamp." );
			}
			nowVal = nowInt.value;
		}
		if ( nowVal <= 0 || nowVal > variables.catalog.MAX_UNIX_TIMESTAMP ) {
			return failResult( "INVALID_CLOCK", "Current epoch timestamp must be a positive 1..12-digit Unix timestamp." );
		}

		// Validate replay tolerance window (0..86400s)
		var tolInt = extractStrictLong( arguments.toleranceSeconds );
		if ( !tolInt.ok
			|| tolInt.value < variables.catalog.MIN_WEBHOOK_TOLERANCE_SECONDS
			|| tolInt.value > variables.catalog.MAX_WEBHOOK_TOLERANCE_SECONDS ) {
			return failResult(
				"INVALID_TOLERANCE",
				"Webhook tolerance must be between " & variables.catalog.MIN_WEBHOOK_TOLERANCE_SECONDS
					& " and " & variables.catalog.MAX_WEBHOOK_TOLERANCE_SECONDS & " seconds."
			);
		}
		var tolVal = tolInt.value;

		// Validate & bound payload BEFORE allocating UTF-8 bytes
		var bodyResult = normalizePayloadBytes( arguments.rawBody );
		if ( !bodyResult.ok ) {
			return failResult( bodyResult.reason, bodyResult.message );
		}
		var payloadBytes = bodyResult.bytes;

		// Parse X-Webhook-Signature header strictly
		var parsedHeader = parseHeader( arguments.signatureHeader );
		if ( !parsedHeader.ok ) {
			return failResult(
				"MALFORMED_HEADER",
				"Header " & variables.catalog.WEBHOOK_SIGNATURE_HEADER
					& " must contain one positive t=<unix> timestamp and 1..16 v1=<64-lower-hex> signatures."
			);
		}

		// Enforce replay tolerance window
		if ( isOutsideTolerance( nowVal, parsedHeader.timestamp, tolVal ) ) {
			return failResult(
				"TIMESTAMP_SKEW",
				"Webhook timestamp " & parsedHeader.timestamp & " is outside the allowed tolerance window (" & tolVal & "s).",
				parsedHeader.timestamp
			);
		}

		// Evaluate EVERY (secret, v1) pair with JVM MessageDigest.isEqual.
		// Zero early exit and integer bitOr so short-circuiting never occurs.
		var anyMatched = 0;
		var matchedSecretIndex = -1;
		var matchedSignatureIndex = -1;
		var digests = parsedHeader.digests;
		var digestCount = arrayLen( digests );

		for ( var sIdx = 1; sIdx <= secretCount; sIdx++ ) {
			var expected = computeHmac( secretBytesList[ sIdx ], parsedHeader.timestamp, payloadBytes );
			for ( var vIdx = 1; vIdx <= digestCount; vIdx++ ) {
				var eqBool = variables.jMessageDigest.isEqual( digests[ vIdx ], expected );
				var eqBit = eqBool ? 1 : 0;
				var firstMask = bitAnd( eqBit, matchedSecretIndex < 0 ? 1 : 0 );
				anyMatched = bitOr( anyMatched, eqBit );
				if ( firstMask == 1 ) {
					matchedSecretIndex = sIdx - 1;
					matchedSignatureIndex = vIdx - 1;
				}
			}
		}

		if ( anyMatched == 0 ) {
			return failResult(
				"SIGNATURE_MISMATCH",
				"None of the v1 signatures in " & variables.catalog.WEBHOOK_SIGNATURE_HEADER & " matched the exact raw payload.",
				parsedHeader.timestamp
			);
		}

		var event = tryParseEnvelope( payloadBytes );
		var msg = "Signature valid (t=" & parsedHeader.timestamp
			& ", matched secret ##" & ( matchedSecretIndex + 1 )
			& ", v1 ##" & ( matchedSignatureIndex + 1 ) & ").";

		var okRes = structNew( "ordered" );
		okRes[ "valid" ] = true;
		okRes[ "reason" ] = "";
		okRes[ "message" ] = msg;
		okRes[ "timestamp" ] = parsedHeader.timestamp;
		okRes[ "matchedSecretIndex" ] = matchedSecretIndex;
		okRes[ "matchedSignatureIndex" ] = matchedSignatureIndex;
		okRes[ "event" ] = event;
		return okRes;
	}

	/**
	 * Generates a valid X-Webhook-Signature header (t={unix},v1={64-lower-hex}) for offline tests.
	 */
	public string function generateHeader( required any secret, required any rawBody, required any timestampSeconds ) {
		if ( !isValidSecret( arguments.secret ) ) {
			throw(
				type = "Paymos.ValidationError",
				message = "Webhook signing secret must start with whsec_ without whitespace, control characters, or unpaired surrogates."
			);
		}
		var tsStr = variables.signer.validateTimestamp( arguments.timestampSeconds );
		var tsLong = variables.jLong.parseLong( tsStr );
		var bodyRes = normalizePayloadBytes( arguments.rawBody );
		if ( !bodyRes.ok ) {
			throw( type = "Paymos.ValidationError", message = bodyRes.message );
		}
		var digest = computeHmac( javaCast( "string", arguments.secret ).getBytes( variables.jStandardCharsets.UTF_8 ), tsLong, bodyRes.bytes );
		return "t=" & tsStr & ",v1=" & variables.signer.bytesToLowerHex( digest );
	}

	/**
	 * Generates a dual-v1 rotation header signed with both primarySecret and previousSecret.
	 */
	public string function generateRotatedHeader(
		required any primarySecret,
		required any previousSecret,
		required any rawBody,
		required any timestampSeconds
	) {
		if ( !isValidSecret( arguments.primarySecret ) || !isValidSecret( arguments.previousSecret ) ) {
			throw(
				type = "Paymos.ValidationError",
				message = "Both primary and previous webhook secrets must start with whsec_ without whitespace or control characters."
			);
		}
		var tsStr = variables.signer.validateTimestamp( arguments.timestampSeconds );
		var tsLong = variables.jLong.parseLong( tsStr );
		var bodyRes = normalizePayloadBytes( arguments.rawBody );
		if ( !bodyRes.ok ) {
			throw( type = "Paymos.ValidationError", message = bodyRes.message );
		}
		var first = variables.signer.bytesToLowerHex(
			computeHmac( javaCast( "string", arguments.primarySecret ).getBytes( variables.jStandardCharsets.UTF_8 ), tsLong, bodyRes.bytes )
		);
		var second = variables.signer.bytesToLowerHex(
			computeHmac( javaCast( "string", arguments.previousSecret ).getBytes( variables.jStandardCharsets.UTF_8 ), tsLong, bodyRes.bytes )
		);
		return "t=" & tsStr & ",v1=" & first & ",v1=" & second;
	}

	/**
	 * Returns true iff secret starts with strict lowercase whsec_, has a non-empty suffix,
	 * fits within 512 chars, and contains only printable non-whitespace ASCII.
	 */
	public boolean function isValidSecret( required any secret ) {
		if ( isNull( arguments.secret ) || !isSimpleValue( arguments.secret ) ) {
			return false;
		}
		var s = javaCast( "string", arguments.secret );
		var n = len( s );
		return n > len( this.WEBHOOK_SECRET_PREFIX )
			&& n <= this.MAX_SECRET_LENGTH
			&& compare( left( s, len( this.WEBHOOK_SECRET_PREFIX ) ), this.WEBHOOK_SECRET_PREFIX ) == 0
			&& !variables.problemDetails.containsWhitespaceOrControl( s )
			&& !variables.problemDetails.containsUnpairedSurrogate( s )
			&& variables.checkoutUrl.isPrintableAsciiOnly( s );
	}

	private struct function extractSignatureHeader( required any headers ) {
		if ( isNull( arguments.headers ) || !isStruct( arguments.headers ) || structIsEmpty( arguments.headers ) ) {
			return {
				"ok"      : false,
				"reason"  : "MALFORMED_HEADER",
				"message" : "Required header " & variables.catalog.WEBHOOK_SIGNATURE_HEADER & " is missing."
			};
		}
		var foundValue = "";
		var hasFound = false;
		var matchCount = 0;

		for ( var rawName in arguments.headers ) {
			var nameStr = javaCast( "string", rawName );
			// Strict RFC 9110 tchar validation: reject whitespace, controls, or invalid header name characters fail-closed
			if ( !len( nameStr )
				|| variables.problemDetails.containsControlChar( nameStr )
				|| !variables.rfc9110HeaderNamePattern.matcher( nameStr ).matches() ) {
				return {
					"ok"      : false,
					"reason"  : "MALFORMED_HEADER",
					"message" : "Header map contains an invalid HTTP header name."
				};
			}
			var lower = lCase( nameStr );
			if ( isForbiddenSignatureAlias( lower ) ) {
				return {
					"ok"      : false,
					"reason"  : "FORBIDDEN_HEADER_ALIAS",
					"message" : "Non-canonical webhook signature header alias rejected; only "
						& variables.catalog.WEBHOOK_SIGNATURE_HEADER & " is permitted."
				};
			}
			if ( compare( lower, "x-webhook-signature" ) == 0 ) {
				var rawVal = arguments.headers[ rawName ];
				if ( isNull( rawVal ) ) {
					return {
						"ok"      : false,
						"reason"  : "MALFORMED_HEADER",
						"message" : "Header " & variables.catalog.WEBHOOK_SIGNATURE_HEADER & " must contain a single non-empty value."
					};
				}
				if ( isArray( rawVal ) ) {
					if ( arrayLen( rawVal ) == 0 ) {
						return {
							"ok"      : false,
							"reason"  : "MALFORMED_HEADER",
							"message" : "Header " & variables.catalog.WEBHOOK_SIGNATURE_HEADER & " must contain exactly one value."
						};
					}
					matchCount += arrayLen( rawVal );
					if ( arrayLen( rawVal ) == 1 ) {
						foundValue = rawVal[ 1 ];
						hasFound = true;
					}
				} else {
					matchCount++;
					foundValue = rawVal;
					hasFound = true;
				}
			}
		}

		if ( matchCount == 0 || !hasFound ) {
			return {
				"ok"      : false,
				"reason"  : "MALFORMED_HEADER",
				"message" : "Required header " & variables.catalog.WEBHOOK_SIGNATURE_HEADER & " is missing."
			};
		}
		if ( matchCount > 1 ) {
			return {
				"ok"      : false,
				"reason"  : "MALFORMED_HEADER",
				"message" : "Duplicate " & variables.catalog.WEBHOOK_SIGNATURE_HEADER & " headers are not permitted."
			};
		}
		return { "ok": true, "header": foundValue };
	}

	private boolean function isForbiddenSignatureAlias( required string lowerHeaderName ) {
		if ( compare( arguments.lowerHeaderName, "x-webhook-signature" ) == 0 ) {
			return false;
		}
		if ( find( "webhook-signature", arguments.lowerHeaderName ) > 0
			|| compare( arguments.lowerHeaderName, "x-signature" ) == 0
			|| compare( arguments.lowerHeaderName, "webhook-sig" ) == 0 ) {
			return true;
		}
		// Never accept paymos-prefixed signature or webhook alias headers.
		return find( "paymos", arguments.lowerHeaderName ) > 0
			&& ( find( "signature", arguments.lowerHeaderName ) > 0 || find( "webhook", arguments.lowerHeaderName ) > 0 );
	}

	private struct function normalizePayloadBytes( required any rawBody ) {
		if ( isNull( arguments.rawBody ) ) {
			return { "ok": false, "reason": "INVALID_PAYLOAD", "message": "Webhook raw payload must not be null." };
		}
		if ( isBinary( arguments.rawBody ) ) {
			if ( arrayLen( arguments.rawBody ) > this.MAX_PAYLOAD_BYTES ) {
				return {
					"ok"      : false,
					"reason"  : "PAYLOAD_TOO_LARGE",
					"message" : "Webhook payload exceeds maximum allowed size (" & this.MAX_PAYLOAD_BYTES & " bytes)."
				};
			}
			return { "ok": true, "bytes": arguments.rawBody };
		}
		if ( !isSimpleValue( arguments.rawBody ) ) {
			return { "ok": false, "reason": "INVALID_PAYLOAD", "message": "Webhook raw payload must be a UTF-8 string or binary byte array." };
		}
		var s = javaCast( "string", arguments.rawBody );
		if ( len( s ) > this.MAX_PAYLOAD_BYTES ) {
			return {
				"ok"      : false,
				"reason"  : "PAYLOAD_TOO_LARGE",
				"message" : "Webhook payload exceeds maximum allowed size (" & this.MAX_PAYLOAD_BYTES & " bytes)."
			};
		}
		if ( variables.problemDetails.containsUnpairedSurrogate( s ) ) {
			return { "ok": false, "reason": "INVALID_PAYLOAD", "message": "Webhook raw payload must not contain unpaired UTF-16 surrogates." };
		}
		var bytes = s.getBytes( variables.jStandardCharsets.UTF_8 );
		if ( arrayLen( bytes ) > this.MAX_PAYLOAD_BYTES ) {
			return {
				"ok"      : false,
				"reason"  : "PAYLOAD_TOO_LARGE",
				"message" : "Webhook payload exceeds maximum allowed size (" & this.MAX_PAYLOAD_BYTES & " bytes)."
			};
		}
		return { "ok": true, "bytes": bytes };
	}

	private struct function parseHeader( required any header ) {
		if ( isNull( arguments.header ) || !isSimpleValue( arguments.header ) ) {
			return { "ok": false };
		}
		var s = javaCast( "string", arguments.header );
		var n = len( s );
		if ( n == 0 || n > this.MAX_HEADER_BYTES ) {
			return { "ok": false };
		}
		if ( arrayLen( s.getBytes( variables.jStandardCharsets.UTF_8 ) ) > this.MAX_HEADER_BYTES ) {
			return { "ok": false };
		}
		if ( variables.problemDetails.containsControlChar( s ) || !variables.checkoutUrl.isPrintableAsciiOnly( s ) ) {
			return { "ok": false };
		}

		var parts = s.split( ",", javaCast( "int", -1 ) );
		var hasTimestamp = false;
		var timestampVal = 0;
		var timestampCount = 0;
		var digests = [];

		for ( var part in parts ) {
			if ( !len( part ) ) {
				return { "ok": false };
			}
			var eq = find( "=", part );
			if ( eq < 2 || eq == len( part ) ) {
				return { "ok": false };
			}
			var key = left( part, eq - 1 );
			var val = right( part, len( part ) - eq );

			if ( compare( key, "t" ) == 0 ) {
				timestampCount++;
				if ( timestampCount > 1 || !variables.signer.isCanonicalPositiveTimestamp( val ) ) {
					return { "ok": false };
				}
				timestampVal = variables.jLong.parseLong( javaCast( "string", val ) );
				hasTimestamp = true;
			} else if ( compare( key, "v1" ) == 0 ) {
				if ( arrayLen( digests ) >= this.MAX_V1_SIGNATURES || !isSixtyFourLowerHex( val ) ) {
					return { "ok": false };
				}
				arrayAppend( digests, lowerHexToBytes( val ) );
			} else {
				return { "ok": false };
			}
		}

		if ( !hasTimestamp || timestampVal <= 0 || timestampCount != 1 || arrayLen( digests ) == 0 ) {
			return { "ok": false };
		}
		return { "ok": true, "timestamp": timestampVal, "digests": digests };
	}

	private boolean function isSixtyFourLowerHex( required string value ) {
		if ( len( arguments.value ) != 64 ) {
			return false;
		}
		for ( var i = 1; i <= 64; i++ ) {
			var code = asc( mid( arguments.value, i, 1 ) );
			var ok = ( code >= 48 && code <= 57 ) || ( code >= 97 && code <= 102 );
			if ( !ok ) {
				return false;
			}
		}
		return true;
	}

	private any function lowerHexToBytes( required string hexStr ) {
		var byteLen = int( len( arguments.hexStr ) / 2 );
		var out = variables.jReflectArray.newInstance( variables.jByteType, javaCast( "int", byteLen ) );
		for ( var i = 0; i < byteLen; i++ ) {
			var hi = lowerHexNibble( asc( mid( arguments.hexStr, i * 2 + 1, 1 ) ) );
			var lo = lowerHexNibble( asc( mid( arguments.hexStr, i * 2 + 2, 1 ) ) );
			var v = bitOr( bitSHLN( hi, 4 ), lo );
			// Convert unsigned 0..255 to signed Java byte (-128..127)
			if ( v >= 128 ) {
				v -= 256;
			}
			variables.jReflectArray.setByte( out, javaCast( "int", i ), javaCast( "byte", v ) );
		}
		return out;
	}

	private numeric function lowerHexNibble( required numeric code ) {
		if ( arguments.code >= 48 && arguments.code <= 57 ) {
			return arguments.code - 48;
		}
		return arguments.code - 87;
	}

	private any function computeHmac( required any secretBytes, required numeric timestampSeconds, required any rawBody ) {
		var mac = variables.jMac.getInstance( this.HMAC_ALGORITHM );
		mac.init( variables.jSecretKeySpec.init( arguments.secretBytes, this.HMAC_ALGORITHM ) );
		var prefix = javaCast( "string", variables.jLong.toString( javaCast( "long", arguments.timestampSeconds ) ) & "." );
		mac.update( prefix.getBytes( variables.jStandardCharsets.US_ASCII ) );
		mac.update( arguments.rawBody );
		return mac.doFinal();
	}

	private boolean function isOutsideTolerance( required numeric nowSeconds, required numeric timestampSeconds, required numeric toleranceSeconds ) {
		var bigNow = variables.jBigInteger.valueOf( javaCast( "long", arguments.nowSeconds ) );
		var bigTs = variables.jBigInteger.valueOf( javaCast( "long", arguments.timestampSeconds ) );
		var bigTol = variables.jBigInteger.valueOf( javaCast( "long", arguments.toleranceSeconds ) );
		var diff = bigNow.subtract( bigTs );
		if ( diff.signum() < 0 ) {
			diff = diff.negate();
		}
		return diff.subtract( bigTol ).signum() > 0;
	}

	private struct function tryParseEnvelope( required any rawBody ) {
		var text = "";
		try {
			text = variables.jStandardCharsets.UTF_8
				.newDecoder()
				.onMalformedInput( variables.jCodingErrorAction.REPORT )
				.onUnmappableCharacter( variables.jCodingErrorAction.REPORT )
				.decode( variables.jByteBuffer.wrap( arguments.rawBody ) )
				.toString();
		} catch ( any ex ) {
			return {};
		}
		// Strip optional UTF-8 BOM
		if ( len( text ) > 0 && asc( left( text, 1 ) ) == 65279 ) {
			text = len( text ) > 1 ? right( text, len( text ) - 1 ) : "";
		}
		var trimmed = trim( text );
		if ( !len( trimmed ) || compare( left( trimmed, 1 ), "{" ) != 0 || compare( right( trimmed, 1 ), "}" ) != 0 ) {
			return {};
		}
		var root = {};
		try {
			root = deserializeJSON( trimmed );
		} catch ( any ex ) {
			return {};
		}
		if ( !isStruct( root ) ) {
			return {};
		}
		if ( !structKeyExists( root, "event_id" ) || isNull( root[ "event_id" ] )
			|| !structKeyExists( root, "event_type" ) || isNull( root[ "event_type" ] )
			|| !structKeyExists( root, "version" ) || isNull( root[ "version" ] )
			|| !structKeyExists( root, "occurred_at" ) || isNull( root[ "occurred_at" ] )
			|| !structKeyExists( root, "data" ) || isNull( root[ "data" ] ) ) {
			return {};
		}
		if ( compare( root[ "event_id" ].getClass().getName(), "java.lang.String" ) != 0
			|| compare( root[ "event_type" ].getClass().getName(), "java.lang.String" ) != 0
			|| !isStruct( root[ "data" ] ) ) {
			return {};
		}
		var eventId = javaCast( "string", root[ "event_id" ] );
		var eventType = javaCast( "string", root[ "event_type" ] );
		var ver = extractStrictLong( root[ "version" ] );
		var occ = extractStrictLong( root[ "occurred_at" ] );

		if ( variables.problemDetails.containsWhitespaceOrControl( eventId )
			|| !len( trim( eventType ) ) || variables.problemDetails.containsControlChar( eventType )
			|| !ver.ok || ver.value < 1 || ver.value > 2147483647
			|| !occ.ok || occ.value <= 0 || occ.value > variables.catalog.MAX_UNIX_TIMESTAMP ) {
			return {};
		}
		try {
			var safeEventId = variables.checkoutUrl.validateSafeIdentifier( eventId, "event_id" );
			if ( compare( safeEventId, eventId ) != 0 ) {
				return {};
			}
		} catch ( any ex ) {
			return {};
		}

		var ev = structNew( "ordered" );
		ev[ "event_id" ] = eventId;
		ev[ "event_type" ] = eventType;
		ev[ "version" ] = javaCast( "int", ver.value );
		ev[ "occurred_at" ] = occ.value;
		ev[ "data" ] = root[ "data" ];
		return ev;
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

	private struct function failResult( required string reason, required string message, numeric timestamp = 0 ) {
		var res = structNew( "ordered" );
		res[ "valid" ] = false;
		res[ "reason" ] = arguments.reason;
		res[ "message" ] = arguments.message;
		res[ "timestamp" ] = arguments.timestamp;
		res[ "matchedSecretIndex" ] = -1;
		res[ "matchedSignatureIndex" ] = -1;
		res[ "event" ] = {};
		return res;
	}

}
