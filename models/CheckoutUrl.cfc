/**
 * Strict Paymos Hosted Checkout URL allowlister, API origin validator, API path validator,
 * and RFC 3986 percent-encoder.
 *
 * Hosted Checkout URLs are strictly allowlisted to:
 *   - https://checkout.paymos.io/invoice/{id}
 *   - https://pay.paymos.io/i/{id}
 *
 * Rejects queries (?), fragments (#), percent-encoding (%), path traversal (..), explicit ports
 * (:443), trailing host dots, userinfo (@), embedded credential prefixes, non-HTTPS schemes
 * (http:, javascript:, data:, HTTPS:), whitespace, control characters, and non-ASCII characters.
 */
component output="false" {

	this.MAX_URL_LENGTH    = 2048;
	this.MAX_DECODE_PASSES = 6;

	public any function init( any catalog = "", any problemDetails = "" ) {
		variables.catalog = isObject( arguments.catalog ) ? arguments.catalog : new PaymosCatalog();
		variables.problemDetails = isObject( arguments.problemDetails ) ? arguments.problemDetails : new ProblemDetails( variables.catalog );

		variables.jPattern = createObject( "java", "java.util.regex.Pattern" );
		variables.jURI = createObject( "java", "java.net.URI" );
		variables.jStandardCharsets = createObject( "java", "java.nio.charset.StandardCharsets" );
		variables.jCodingErrorAction = createObject( "java", "java.nio.charset.CodingErrorAction" );
		variables.jByteBuffer = createObject( "java", "java.nio.ByteBuffer" );
		variables.jInteger = createObject( "java", "java.lang.Integer" );

		variables.safeCheckoutIdPattern = variables.jPattern.compile( "\A[A-Za-z0-9_-]{1,128}\z" );
		variables.safeIdentifierPattern = variables.jPattern.compile( "\A[A-Za-z0-9_\-.:]{1,128}\z" );
		variables.loopbackOriginPattern = variables.jPattern.compile( "\Ahttp://(127\.0\.0\.1|localhost|\[::1\])(?::([1-9][0-9]{0,4}))?/?\z" );
		variables.forbiddenPathPercentPattern = variables.jPattern.compile( "(?i)%(?:2e|2f|25|5c|3f|23|0[0-9a-f]|1[0-9a-f]|7f)" );
		variables.embeddedKeyPrefixes = [
			"pk_live_", "pk_test_",
			"rk_live_", "rk_test_",
			"sk_live_", "sk_test_",
			"rs_live_", "rs_test_",
			"whsec_", "wgt_"
		];
		return this;
	}

	/**
	 * Strictly validates a canonical Paymos Hosted Checkout URL and returns the exact URL string.
	 */
	public string function validate( required any url ) {
		if ( isNull( arguments.url ) || !isSimpleValue( arguments.url ) ) {
			throw(
				type = "Paymos.ValidationError",
				message = "Checkout URL must be a valid canonical https://checkout.paymos.io/invoice/{id} or https://pay.paymos.io/i/{id} URL."
			);
		}
		var s = javaCast( "string", arguments.url );
		var n = len( s );
		if ( n == 0 || n > this.MAX_URL_LENGTH || !isPrintableAsciiOnly( s ) || containsUrlForbiddenMetaChars( s ) ) {
			throw(
				type = "Paymos.ValidationError",
				message = "Checkout URL must be a valid canonical https://checkout.paymos.io/invoice/{id} or https://pay.paymos.io/i/{id} URL."
			);
		}
		if ( n < 8 || compare( left( s, 8 ), "https://" ) != 0 ) {
			throw( type = "Paymos.ValidationError", message = "Checkout URL must use exact lowercase https://." );
		}

		var afterScheme = right( s, n - 8 );
		var slashIdx = find( "/", afterScheme );
		if ( slashIdx <= 1 ) {
			throw( type = "Paymos.ValidationError", message = "Checkout URL must include a canonical checkout path." );
		}
		var rawAuthority = left( afterScheme, slashIdx - 1 );
		if ( find( ":", rawAuthority ) > 0 || find( "@", rawAuthority ) > 0 || compare( right( rawAuthority, 1 ), "." ) == 0 ) {
			throw(
				type = "Paymos.ValidationError",
				message = "Checkout URL must not contain credentials, explicit ports, or trailing host dots."
			);
		}

		var expectedHost = "";
		var expectedPrefix = "";
		if ( compare( rawAuthority, "checkout.paymos.io" ) == 0 ) {
			expectedHost = "checkout.paymos.io";
			expectedPrefix = "/invoice/";
		} else if ( compare( rawAuthority, "pay.paymos.io" ) == 0 ) {
			expectedHost = "pay.paymos.io";
			expectedPrefix = "/i/";
		} else {
			throw(
				type = "Paymos.ValidationError",
				message = "Checkout URL host must be strictly checkout.paymos.io or pay.paymos.io."
			);
		}

		var rawPath = mid( afterScheme, slashIdx, len( afterScheme ) - slashIdx + 1 );
		if ( len( rawPath ) <= len( expectedPrefix ) || compare( left( rawPath, len( expectedPrefix ) ), expectedPrefix ) != 0 ) {
			throw( type = "Paymos.ValidationError", message = "Checkout URL path must start with " & expectedPrefix & "." );
		}

		var safeId = right( rawPath, len( rawPath ) - len( expectedPrefix ) );
		if ( !variables.safeCheckoutIdPattern.matcher( javaCast( "string", safeId ) ).matches() ) {
			throw( type = "Paymos.ValidationError", message = "Checkout URL must contain a single safe invoice identifier segment." );
		}
		if ( variables.problemDetails.containsAnchoredSecretPrefix( safeId )
			|| variables.problemDetails.containsAnchoredSecretPrefix( s )
			|| containsEmbeddedKeyPrefix( safeId ) ) {
			throw( type = "Paymos.ValidationError", message = "Checkout URL must not contain embedded Paymos credential prefixes." );
		}

		var uri = "";
		try {
			uri = variables.jURI.create( javaCast( "string", s ) );
		} catch ( any ex ) {
			throw( type = "Paymos.ValidationError", message = "Checkout URL is not a valid URI." );
		}
		var scheme = uri.getScheme();
		var host = uri.getHost();
		var uriRawPath = uri.getRawPath();
		var ascii = uri.toASCIIString();
		if ( isNull( scheme ) || compare( scheme, "https" ) != 0
			|| isNull( host ) || compare( host, expectedHost ) != 0
			|| uri.getPort() != -1
			|| !isNull( uri.getRawUserInfo() )
			|| !isNull( uri.getRawQuery() )
			|| !isNull( uri.getRawFragment() )
			|| isNull( uriRawPath ) || compare( uriRawPath, rawPath ) != 0
			|| compare( ascii, s ) != 0 ) {
			throw( type = "Paymos.ValidationError", message = "Checkout URL failed canonical URI verification." );
		}
		return ascii;
	}

	/**
	 * Returns true iff url passes strict Hosted Checkout allowlist validation.
	 */
	public boolean function isValid( required any url ) {
		try {
			validate( arguments.url );
			return true;
		} catch ( any ex ) {
			return false;
		}
	}

	/**
	 * Builds and strictly validates https://checkout.paymos.io/invoice/{invoiceId}.
	 */
	public string function buildInvoiceUrl( required any invoiceId ) {
		validateCheckoutInvoiceId( arguments.invoiceId );
		return validate( variables.catalog.CHECKOUT_BASE_URL & javaCast( "string", arguments.invoiceId ) );
	}

	/**
	 * Builds and strictly validates https://pay.paymos.io/i/{invoiceId}.
	 */
	public string function buildShortInvoiceUrl( required any invoiceId ) {
		validateCheckoutInvoiceId( arguments.invoiceId );
		return validate( variables.catalog.SHORT_CHECKOUT_BASE_URL & javaCast( "string", arguments.invoiceId ) );
	}

	/**
	 * Validates a Hosted Checkout URL and returns its invoice identifier segment.
	 */
	public string function extractInvoiceId( required any url ) {
		var validUrl = validate( arguments.url );
		var uri = variables.jURI.create( javaCast( "string", validUrl ) );
		var rawPath = uri.getRawPath();
		if ( len( rawPath ) > 9 && compare( left( rawPath, 9 ), "/invoice/" ) == 0 ) {
			return right( rawPath, len( rawPath ) - 9 );
		}
		return right( rawPath, len( rawPath ) - 3 );
	}

	/**
	 * Strictly locks the Paymos Merchant API origin to https://api.paymos.io.
	 * Optional allowLoopbackHttp permits http://127.0.0.1[:port], http://localhost[:port], or
	 * http://[::1][:port] strictly for offline automated testing.
	 */
	public string function validateApiOrigin( required any baseUrl, boolean allowLoopbackHttp = false ) {
		if ( isNull( arguments.baseUrl ) || !isSimpleValue( arguments.baseUrl ) ) {
			throw( type = "Paymos.ConfigurationError", message = "API origin is strictly locked to " & variables.catalog.API_BASE_URL & "." );
		}
		var s = javaCast( "string", arguments.baseUrl );
		var n = len( s );
		if ( n == 0 || n > this.MAX_URL_LENGTH || !isPrintableAsciiOnly( s ) ) {
			throw( type = "Paymos.ConfigurationError", message = "API origin is strictly locked to " & variables.catalog.API_BASE_URL & "." );
		}
		if ( compare( s, variables.catalog.API_BASE_URL ) == 0 || compare( s, variables.catalog.API_BASE_URL & "/" ) == 0 ) {
			return variables.catalog.API_BASE_URL;
		}
		if ( arguments.allowLoopbackHttp ) {
			var matcher = variables.loopbackOriginPattern.matcher( javaCast( "string", s ) );
			if ( matcher.matches() ) {
				var portGroup = matcher.group( javaCast( "int", 2 ) );
				if ( !isNull( portGroup ) && len( portGroup ) ) {
					var port = variables.jInteger.parseInt( javaCast( "string", portGroup ) );
					if ( port < 1 || port > 65535 ) {
						throw( type = "Paymos.ConfigurationError", message = "Loopback API port is out of range." );
					}
				}
				try {
					var uri = variables.jURI.create( javaCast( "string", s ) );
					var rawPath = uri.getRawPath();
					var pathEmpty = isNull( rawPath ) || !len( rawPath ) || compare( rawPath, "/" ) == 0;
					if ( compare( uri.getScheme(), "http" ) == 0
						&& isNull( uri.getRawUserInfo() )
						&& isNull( uri.getRawQuery() )
						&& isNull( uri.getRawFragment() )
						&& pathEmpty ) {
						return compare( right( s, 1 ), "/" ) == 0 ? left( s, n - 1 ) : s;
					}
				} catch ( any ex ) {
					throw( type = "Paymos.ConfigurationError", message = "API base URL is not a valid URI." );
				}
			}
		}
		throw( type = "Paymos.ConfigurationError", message = "API origin is strictly locked to " & variables.catalog.API_BASE_URL & "." );
	}

	/**
	 * Strictly validates an API request path against traversal, smuggling, disallowed delimiters,
	 * multi-pass percent-encoding tricks, and embedded credential prefixes.
	 */
	public string function validateApiPath( required any path ) {
		if ( isNull( arguments.path ) || !isSimpleValue( arguments.path ) ) {
			throw( type = "Paymos.ValidationError", message = "API request path must start with '/' and contain only safe printable ASCII segments." );
		}
		var s = javaCast( "string", arguments.path );
		var n = len( s );
		if ( n == 0 || n > this.MAX_URL_LENGTH
			|| compare( left( s, 1 ), "/" ) != 0
			|| !isPrintableAsciiOnly( s )
			|| containsDisallowedUriDelimiter( s )
			|| find( "//", s ) > 0
			|| find( "\", s ) > 0
			|| find( "?", s ) > 0
			|| find( "##", s ) > 0
			|| hasMalformedPercentEscape( s )
			|| variables.forbiddenPathPercentPattern.matcher( s ).find() ) {
			throw( type = "Paymos.ValidationError", message = "API request path must start with '/' and contain only safe printable ASCII segments." );
		}
		if ( hasDotSegment( s ) ) {
			throw( type = "Paymos.ValidationError", message = "API request path must not contain '.' or '..' segments." );
		}
		if ( variables.problemDetails.containsAnchoredSecretPrefix( s ) ) {
			throw( type = "Paymos.ValidationError", message = "API request path must not contain embedded Paymos credential prefixes." );
		}

		try {
			var parsed = variables.jURI.create( javaCast( "string", variables.catalog.API_BASE_URL & s ) );
			if ( isNull( parsed.getRawPath() )
				|| compare( parsed.getRawPath(), s ) != 0
				|| !isNull( parsed.getRawQuery() )
				|| !isNull( parsed.getRawFragment() ) ) {
				throw( type = "Paymos.ValidationError", message = "API request path failed canonical URI verification." );
			}
		} catch ( Paymos.ValidationError rethrowEx ) {
			rethrow;
		} catch ( any ex ) {
			throw( type = "Paymos.ValidationError", message = "API request path is not a valid RFC 3986 URI path." );
		}

		var cur = s;
		for ( var pass = 1; pass <= this.MAX_DECODE_PASSES; pass++ ) {
			if ( find( "%", cur ) == 0 ) {
				break;
			}
			if ( hasMalformedPercentEscape( cur ) || variables.forbiddenPathPercentPattern.matcher( javaCast( "string", cur ) ).find() ) {
				throw( type = "Paymos.ValidationError", message = "API request path contains disallowed or malformed percent-encoding." );
			}
			var decoded = decodePercentStrictUtf8( cur );
			if ( compare( decoded, cur ) == 0 ) {
				break;
			}
			cur = decoded;
			if ( !isPrintableAsciiOnly( cur )
				|| containsDisallowedUriDelimiter( cur )
				|| find( "//", cur ) > 0
				|| find( "\", cur ) > 0
				|| find( "?", cur ) > 0
				|| find( "##", cur ) > 0
				|| hasDotSegment( cur )
				|| variables.problemDetails.containsAnchoredSecretPrefix( cur )
				|| variables.forbiddenPathPercentPattern.matcher( javaCast( "string", cur ) ).find() ) {
				throw( type = "Paymos.ValidationError", message = "API request path failed multi-pass traversal or credential validation." );
			}
			if ( find( "%", cur ) > 0 && hasMalformedPercentEscape( cur ) ) {
				throw( type = "Paymos.ValidationError", message = "API request path contains nested malformed percent-encoding." );
			}
		}
		if ( find( "%", cur ) > 0 ) {
			throw( type = "Paymos.ValidationError", message = "API request path contains deeply nested percent-encoding." );
		}
		return s;
	}

	/**
	 * Validates a Paymos invoice, event, or external identifier against controls, traversal, and credentials.
	 */
	public string function validateSafeIdentifier( required any value, string label = "Identifier" ) {
		if ( isNull( arguments.value ) || !isSimpleValue( arguments.value ) ) {
			throw( type = "Paymos.ValidationError", message = arguments.label & " is required." );
		}
		var s = javaCast( "string", arguments.value );
		if ( variables.problemDetails.containsControlChar( s ) || variables.problemDetails.containsUnpairedSurrogate( s ) ) {
			throw( type = "Paymos.ValidationError", message = arguments.label & " must not contain control characters or unpaired surrogates." );
		}
		var trimmed = trim( s );
		if ( !len( trimmed ) ) {
			throw( type = "Paymos.ValidationError", message = arguments.label & " is required." );
		}
		if ( compare( trimmed, "." ) == 0 || compare( trimmed, ".." ) == 0 || find( "..", trimmed ) > 0 ) {
			throw( type = "Paymos.ValidationError", message = arguments.label & " must not contain dot path segments." );
		}
		if ( !variables.safeIdentifierPattern.matcher( javaCast( "string", trimmed ) ).matches() ) {
			throw(
				type = "Paymos.ValidationError",
				message = arguments.label & " must be 1-128 characters using letters, digits, '-', '_', '.', or ':'."
			);
		}
		if ( variables.problemDetails.containsAnchoredSecretPrefix( trimmed ) || containsEmbeddedKeyPrefix( trimmed ) ) {
			throw( type = "Paymos.ValidationError", message = arguments.label & " must not contain embedded Paymos credential prefixes." );
		}
		return trimmed;
	}

	/**
	 * RFC 3986 percent-encodes a single path segment after rejecting blank values, dot segments,
	 * control characters, unpaired surrogates, and credential prefixes.
	 */
	public string function encodePathSegment( required any segment, string label = "Path segment" ) {
		if ( isNull( arguments.segment ) || !isSimpleValue( arguments.segment ) ) {
			throw( type = "Paymos.ValidationError", message = arguments.label & " is required." );
		}
		var s = javaCast( "string", arguments.segment );
		if ( !len( trim( s ) ) ) {
			throw( type = "Paymos.ValidationError", message = arguments.label & " is required." );
		}
		if ( variables.problemDetails.containsControlChar( s ) || variables.problemDetails.containsUnpairedSurrogate( s ) ) {
			throw( type = "Paymos.ValidationError", message = arguments.label & " must not contain control characters or unpaired surrogates." );
		}
		if ( compare( s, "." ) == 0 || compare( s, ".." ) == 0 ) {
			throw( type = "Paymos.ValidationError", message = arguments.label & " must not be '.' or '..'." );
		}
		if ( variables.problemDetails.containsAnchoredSecretPrefix( s ) || containsEmbeddedKeyPrefix( s ) ) {
			throw( type = "Paymos.ValidationError", message = arguments.label & " must not contain embedded Paymos credential prefixes." );
		}
		return rfc3986Encode( s );
	}

	/**
	 * RFC 3986 percent-encodes a UTF-8 string keeping only unreserved characters (A-Za-z0-9-._~)
	 * with uppercase hex escapes.
	 */
	public string function rfc3986Encode( required any value ) {
		if ( isNull( arguments.value ) || !isSimpleValue( arguments.value ) ) {
			throw( type = "Paymos.ValidationError", message = "Value to RFC 3986 encode must not be null." );
		}
		var s = javaCast( "string", arguments.value );
		if ( variables.problemDetails.containsUnpairedSurrogate( s ) ) {
			throw( type = "Paymos.ValidationError", message = "Value to RFC 3986 encode must not contain unpaired UTF-16 surrogates." );
		}
		return rfc3986EncodeBytes( s.getBytes( variables.jStandardCharsets.UTF_8 ), true );
	}

	public string function rfc3986EncodeBytes( required any bytes, boolean uppercaseHex = true ) {
		var hex = arguments.uppercaseHex ? "0123456789ABCDEF" : "0123456789abcdef";
		var n = arrayLen( arguments.bytes );
		var out = createObject( "java", "java.lang.StringBuilder" ).init( javaCast( "int", n ) );
		for ( var i = 1; i <= n; i++ ) {
			var b = bitAnd( arguments.bytes[ i ], 255 );
			var unreserved = ( b >= 97 && b <= 122 )
				|| ( b >= 65 && b <= 90 )
				|| ( b >= 48 && b <= 57 )
				|| b == 45 || b == 46 || b == 95 || b == 126;
			if ( unreserved ) {
				out.append( chr( b ) );
			} else {
				out.append( "%" );
				out.append( mid( hex, bitSHRN( b, 4 ) + 1, 1 ) );
				out.append( mid( hex, bitAnd( b, 15 ) + 1, 1 ) );
			}
		}
		return out.toString();
	}

	public string function decodePercentStrictUtf8( required string value ) {
		var jStr = javaCast( "string", arguments.value );
		var n = jStr.length();
		var baos = createObject( "java", "java.io.ByteArrayOutputStream" ).init( javaCast( "int", n ) );
		var i = 0;
		while ( i < n ) {
			var c = charCodeAt( jStr, i );
			if ( c == 37 ) {
				if ( i + 2 >= n ) {
					throw( type = "Paymos.ValidationError", message = "Malformed percent-escape sequence." );
				}
				var hi = hexDigitCode( charCodeAt( jStr, i + 1 ) );
				var lo = hexDigitCode( charCodeAt( jStr, i + 2 ) );
				if ( hi < 0 || lo < 0 ) {
					throw( type = "Paymos.ValidationError", message = "Malformed percent-escape sequence." );
				}
				baos.write( javaCast( "int", bitOr( bitSHLN( hi, 4 ), lo ) ) );
				i += 3;
			} else if ( c < 128 ) {
				baos.write( javaCast( "int", c ) );
				i += 1;
			} else if ( c >= 55296 && c <= 56319 ) {
				if ( i + 1 >= n ) {
					throw( type = "Paymos.ValidationError", message = "Unpaired UTF-16 surrogate in percent-encoded string." );
				}
				var low = charCodeAt( jStr, i + 1 );
				if ( low < 56320 || low > 57343 ) {
					throw( type = "Paymos.ValidationError", message = "Unpaired UTF-16 surrogate in percent-encoded string." );
				}
				var pairBytes = jStr.substring( javaCast( "int", i ), javaCast( "int", i + 2 ) ).getBytes( variables.jStandardCharsets.UTF_8 );
				baos.write( pairBytes, javaCast( "int", 0 ), javaCast( "int", arrayLen( pairBytes ) ) );
				i += 2;
			} else if ( c >= 56320 && c <= 57343 ) {
				throw( type = "Paymos.ValidationError", message = "Unpaired UTF-16 surrogate in percent-encoded string." );
			} else {
				var chBytes = jStr.substring( javaCast( "int", i ), javaCast( "int", i + 1 ) ).getBytes( variables.jStandardCharsets.UTF_8 );
				baos.write( chBytes, javaCast( "int", 0 ), javaCast( "int", arrayLen( chBytes ) ) );
				i += 1;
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
			throw( type = "Paymos.ValidationError", message = "Invalid UTF-8 percent-encoded sequence." );
		}
	}

	public struct function inspectMultiPass( required string value ) {
		var passes = [ arguments.value ];
		var cur = arguments.value;
		for ( var pass = 1; pass <= this.MAX_DECODE_PASSES; pass++ ) {
			if ( !hasValidPercentEscape( cur ) ) {
				return { "passes": passes, "exceededMaxPasses": false };
			}
			var next = decodeValidPercentRunsOnce( cur );
			if ( compare( next, cur ) == 0 ) {
				return { "passes": passes, "exceededMaxPasses": false };
			}
			arrayAppend( passes, next );
			cur = next;
		}
		var still = hasValidPercentEscape( cur ) && compare( decodeValidPercentRunsOnce( cur ), cur ) != 0;
		return { "passes": passes, "exceededMaxPasses": still };
	}

	public boolean function isPrintableAsciiOnly( required any value ) {
		return variables.problemDetails.isPrintableAsciiOnly( arguments.value );
	}

	public boolean function hasMalformedPercentEscape( required string value ) {
		var jStr = javaCast( "string", arguments.value );
		var n = jStr.length();
		for ( var i = 0; i < n; i++ ) {
			if ( charCodeAt( jStr, i ) == 37 ) {
				if ( i + 2 >= n || hexDigitCode( charCodeAt( jStr, i + 1 ) ) < 0 || hexDigitCode( charCodeAt( jStr, i + 2 ) ) < 0 ) {
					return true;
				}
			}
		}
		return false;
	}

	private void function validateCheckoutInvoiceId( required any invoiceId ) {
		if ( isNull( arguments.invoiceId ) || !isSimpleValue( arguments.invoiceId ) ) {
			throw( type = "Paymos.ValidationError", message = "Invoice ID must match [A-Za-z0-9_-]{1,128}." );
		}
		var s = javaCast( "string", arguments.invoiceId );
		if ( !variables.safeCheckoutIdPattern.matcher( s ).matches() ) {
			throw( type = "Paymos.ValidationError", message = "Invoice ID must match [A-Za-z0-9_-]{1,128}." );
		}
		if ( variables.problemDetails.containsAnchoredSecretPrefix( s ) || containsEmbeddedKeyPrefix( s ) ) {
			throw( type = "Paymos.ValidationError", message = "Invoice ID must not contain embedded Paymos credential prefixes." );
		}
	}

	private boolean function containsEmbeddedKeyPrefix( required string value ) {
		var lower = lCase( arguments.value );
		for ( var prefix in variables.embeddedKeyPrefixes ) {
			if ( find( prefix, lower ) > 0 ) {
				return true;
			}
		}
		return false;
	}

	private boolean function containsDisallowedUriDelimiter( required string value ) {
		var jStr = javaCast( "string", arguments.value );
		var n = jStr.length();
		for ( var i = 0; i < n; i++ ) {
			var c = charCodeAt( jStr, i );
			if ( c == 123 || c == 125 || c == 91 || c == 93 || c == 124 || c == 94
				|| c == 60 || c == 62 || c == 34 || c == 96 || c == 39 ) {
				return true;
			}
		}
		return false;
	}

	private boolean function containsUrlForbiddenMetaChars( required string value ) {
		if ( containsDisallowedUriDelimiter( arguments.value ) ) {
			return true;
		}
		var jStr = javaCast( "string", arguments.value );
		var n = jStr.length();
		for ( var i = 0; i < n; i++ ) {
			var c = charCodeAt( jStr, i );
			// \ ? # @ %
			if ( c == 92 || c == 63 || c == 35 || c == 64 || c == 37 ) {
				return true;
			}
		}
		return false;
	}

	private boolean function hasDotSegment( required string path ) {
		var parts = javaCast( "string", arguments.path ).split( "/", javaCast( "int", -1 ) );
		for ( var seg in parts ) {
			if ( compare( seg, "." ) == 0 || compare( seg, ".." ) == 0 ) {
				return true;
			}
		}
		return false;
	}

	private boolean function hasValidPercentEscape( required string value ) {
		var jStr = javaCast( "string", arguments.value );
		var n = jStr.length();
		for ( var i = 0; i + 2 < n; i++ ) {
			if ( isValidPercentAt( jStr, i ) ) {
				return true;
			}
		}
		return false;
	}

	private string function decodeValidPercentRunsOnce( required string value ) {
		var jStr = javaCast( "string", arguments.value );
		var n = jStr.length();
		var out = createObject( "java", "java.lang.StringBuilder" ).init( javaCast( "int", n ) );
		var i = 0;
		while ( i < n ) {
			if ( isValidPercentAt( jStr, i ) ) {
				var baos = createObject( "java", "java.io.ByteArrayOutputStream" ).init();
				while ( i < n && isValidPercentAt( jStr, i ) ) {
					var b = bitOr( bitSHLN( hexDigitCode( charCodeAt( jStr, i + 1 ) ), 4 ), hexDigitCode( charCodeAt( jStr, i + 2 ) ) );
					baos.write( javaCast( "int", b ) );
					i += 3;
				}
				try {
					out.append(
						variables.jStandardCharsets.UTF_8
							.newDecoder()
							.onMalformedInput( variables.jCodingErrorAction.REPLACE )
							.onUnmappableCharacter( variables.jCodingErrorAction.REPLACE )
							.decode( variables.jByteBuffer.wrap( baos.toByteArray() ) )
							.toString()
					);
				} catch ( any ex ) {
					out.append( chr( 65533 ) );
				}
			} else {
				out.append( jStr.substring( javaCast( "int", i ), javaCast( "int", i + 1 ) ) );
				i++;
			}
		}
		return out.toString();
	}

	private boolean function isValidPercentAt( required any jStr, required numeric idx ) {
		return arguments.idx + 2 < arguments.jStr.length()
			&& charCodeAt( arguments.jStr, arguments.idx ) == 37
			&& hexDigitCode( charCodeAt( arguments.jStr, arguments.idx + 1 ) ) >= 0
			&& hexDigitCode( charCodeAt( arguments.jStr, arguments.idx + 2 ) ) >= 0;
	}

	private numeric function charCodeAt( required any jStr, required numeric zeroIdx ) {
		return asc( arguments.jStr.substring( javaCast( "int", arguments.zeroIdx ), javaCast( "int", arguments.zeroIdx + 1 ) ) );
	}

	private numeric function hexDigitCode( required numeric code ) {
		if ( arguments.code >= 48 && arguments.code <= 57 ) {
			return arguments.code - 48;
		}
		if ( arguments.code >= 97 && arguments.code <= 102 ) {
			return arguments.code - 87;
		}
		if ( arguments.code >= 65 && arguments.code <= 70 ) {
			return arguments.code - 55;
		}
		return -1;
	}

}
