/**
 * RFC 9457 Problem Details parser, builder, and serializer paired with a guaranteed linear-time
 * O(N) fail-closed secret redactor and surrogate-safe truncator.
 *
 * - Emits strict RFC 9457 headers:
 *     Content-Type: application/problem+json; charset=utf-8
 *     X-Content-Type-Options: nosniff
 *     Cache-Control: no-store
 * - Always preserves top-level detail, code, and field separately from errors[]; NEVER promotes
 *   or indexes the first item of errors to top-level request error properties.
 * - Redacts Paymos credentials, HMAC-SHA256 headers (including space, tab, +, %09, %20),
 *   t=...,v1=... webhook digests, and explicit caller secrets across raw text, multi-pass %XX,
 *   JSON \u00XX, extended \u{...}, \xXX, and control-byte prefixes (%0A/%09), failing closed on
 *   deeply nested escape evasion (> 6 passes).
 */
component output="false" {

	this.PROBLEM_JSON_MEDIA_TYPE_BASE = "application/problem+json";
	this.PROBLEM_JSON_MEDIA_TYPE      = "application/problem+json; charset=utf-8";
	this.HEADER_X_CONTENT_TYPE_OPTIONS = "nosniff";
	this.HEADER_CACHE_CONTROL          = "no-store";
	this.REDACTED                      = "[REDACTED]";
	this.MIN_EXPLICIT_SECRET_LENGTH    = 6;
	this.MAX_DECODE_PASSES             = 6;
	this.MAX_FIELD_ERRORS              = 50;
	this.MAX_TEXT_LENGTH               = 512;
	this.MAX_BODY_BYTES                = 1048576;

	public any function init( any catalog = "" ) {
		variables.catalog = isObject( arguments.catalog ) ? arguments.catalog : new PaymosCatalog();
		variables.jPattern = createObject( "java", "java.util.regex.Pattern" );
		variables.jCharacter = createObject( "java", "java.lang.Character" );
		variables.jStandardCharsets = createObject( "java", "java.nio.charset.StandardCharsets" );
		variables.jCodingErrorAction = createObject( "java", "java.nio.charset.CodingErrorAction" );
		variables.jByteBuffer = createObject( "java", "java.nio.ByteBuffer" );
		variables.jURI = createObject( "java", "java.net.URI" );
		variables.jInteger = createObject( "java", "java.lang.Integer" );
		variables.jLong = createObject( "java", "java.lang.Long" );

		variables.validCodePattern = variables.jPattern.compile( "\A[a-z0-9_.-]{1,64}\z" );
		variables.safeFragmentPattern = variables.jPattern.compile( "\A[A-Za-z0-9_.-]{1,128}\z" );
		variables.anchoredSecretPrefixPattern = variables.jPattern.compile(
			"(?i)(?:\A|[^A-Za-z0-9])(?:(?:pk|rk|sk|rs)_(?:live|test)_|(?:whsec|wgt)_)"
		);
		variables.forbiddenPathPercentPattern = variables.jPattern.compile(
			"(?i)%(?:2e|2f|25|5c|3f|23|0[0-9a-f]|1[0-9a-f]|7f)"
		);

		variables.credentialPrefixes = [
			"pk_live_", "pk_test_",
			"rk_live_", "rk_test_",
			"sk_live_", "sk_test_",
			"rs_live_", "rs_test_",
			"whsec_", "wgt_"
		];
		variables.redactedUpper = uCase( this.REDACTED );
		return this;
	}

	/**
	 * Returns the mandatory RFC 9457 HTTP security and content-type response headers.
	 */
	public struct function responseHeaders() {
		var headers = structNew( "ordered" );
		headers[ "Content-Type" ] = this.PROBLEM_JSON_MEDIA_TYPE;
		headers[ "X-Content-Type-Options" ] = this.HEADER_X_CONTENT_TYPE_OPTIONS;
		headers[ "Cache-Control" ] = this.HEADER_CACHE_CONTROL;
		return headers;
	}

	/**
	 * Returns true iff code matches ^[a-z0-9_.-]{1,64}$.
	 */
	public boolean function isValidCode( required any code ) {
		if ( isNull( arguments.code ) || !isSimpleValue( arguments.code ) ) {
			return false;
		}
		return variables.validCodePattern.matcher( javaCast( "string", arguments.code ) ).matches();
	}

	/**
	 * Returns true iff code is syntactically valid and contains no credentials or active secrets.
	 */
	public boolean function isSafeCode( required any code, array activeSecrets = [] ) {
		if ( !isValidCode( arguments.code ) ) {
			return false;
		}
		var s = javaCast( "string", arguments.code );
		if ( containsAnchoredSecretPrefix( s ) ) {
			return false;
		}
		return compare( redactSecrets( s, arguments.activeSecrets ), s ) == 0;
	}

	/**
	 * Builds the canonical Paymos RFC 9457 error documentation type URI for a safe code.
	 */
	public string function typeUri( required any code ) {
		if ( !isSafeCode( arguments.code ) ) {
			return variables.catalog.ERROR_CODES_DOCS_URL;
		}
		return variables.catalog.ERROR_CODES_DOCS_URL & "##" & javaCast( "string", arguments.code );
	}

	/**
	 * Returns true iff uri is strictly "about:blank" or a safe https://paymos.io/... URI without
	 * credentials, explicit ports, queries, traversal, control chars, or raw/encoded secrets.
	 */
	public boolean function isValidTypeUri( required any uri, array activeSecrets = [] ) {
		if ( isNull( arguments.uri ) || !isSimpleValue( arguments.uri ) ) {
			return false;
		}
		var s = javaCast( "string", arguments.uri );
		var n = len( s );
		if ( n == 0 || n > this.MAX_TEXT_LENGTH ) {
			return false;
		}
		if ( compare( s, "about:blank" ) == 0 ) {
			return true;
		}
		if ( !isPrintableAsciiOnly( s ) || containsDisallowedUriDelimiter( s ) ) {
			return false;
		}
		if ( find( "\", s ) > 0 || find( "@", s ) > 0 || find( "?", s ) > 0 ) {
			return false;
		}
		var prefix = "https://paymos.io";
		if ( n < len( prefix ) || compare( left( s, len( prefix ) ), prefix ) != 0 ) {
			return false;
		}
		var rest = n == len( prefix ) ? "" : right( s, n - len( prefix ) );
		var pathPart = "/";
		var fragmentPart = "";
		var hasFragment = false;
		if ( len( rest ) == 0 ) {
			pathPart = "/";
		} else if ( compare( left( rest, 1 ), "/" ) == 0 ) {
			var hashIdx = find( "##", rest );
			if ( hashIdx > 0 ) {
				pathPart = left( rest, hashIdx - 1 );
				fragmentPart = hashIdx < len( rest ) ? mid( rest, hashIdx + 1, len( rest ) - hashIdx ) : "";
				hasFragment = true;
			} else {
				pathPart = rest;
			}
		} else if ( compare( left( rest, 1 ), "##" ) == 0 ) {
			pathPart = "/";
			fragmentPart = len( rest ) > 1 ? mid( rest, 2, len( rest ) - 1 ) : "";
			hasFragment = true;
		} else {
			return false;
		}

		try {
			var parsed = variables.jURI.create( javaCast( "string", s ) );
			var scheme = parsed.getScheme();
			var host = parsed.getHost();
			if ( isNull( scheme ) || compare( scheme, "https" ) != 0
				|| isNull( host ) || compare( host, "paymos.io" ) != 0
				|| parsed.getPort() != -1
				|| !isNull( parsed.getRawUserInfo() )
				|| !isNull( parsed.getRawQuery() ) ) {
				return false;
			}
		} catch ( any ex ) {
			return false;
		}

		if ( !isSafeTypePath( pathPart ) ) {
			return false;
		}
		if ( hasFragment && !variables.safeFragmentPattern.matcher( javaCast( "string", fragmentPart ) ).matches() ) {
			return false;
		}

		var mpPath = inspectPercentMultiPass( pathPart );
		var mpUri = inspectPercentMultiPass( s );
		if ( mpPath.exceeded || mpUri.exceeded ) {
			return false;
		}
		for ( var p1 in mpPath.passes ) {
			if ( !isSafeTypePass( p1, arguments.activeSecrets ) ) {
				return false;
			}
		}
		for ( var p2 in mpUri.passes ) {
			if ( !isSafeTypePass( p2, arguments.activeSecrets ) ) {
				return false;
			}
		}
		return true;
	}

	/**
	 * Maps an HTTP status code to its default canonical machine-readable error code.
	 */
	public string function defaultCodeForStatus( required numeric httpStatus ) {
		var s = int( arguments.httpStatus );
		var mapped = variables.catalog.httpErrorCategory( s );
		if ( len( mapped ) ) {
			return mapped;
		}
		switch ( s ) {
			case 413: return "payload_too_large";
			case 415: return "unsupported_media_type";
			case 502: return "bad_gateway";
			case 504: return "request_timeout";
			default:  return "api_error";
		}
	}

	/**
	 * Maps an HTTP status code to a fixed human-readable RFC 9457 title.
	 */
	public string function defaultTitleForStatus( required numeric httpStatus ) {
		switch ( int( arguments.httpStatus ) ) {
			case 400: return "Bad Request";
			case 401: return "Authentication Failed";
			case 403: return "Permission Denied";
			case 404: return "Not Found";
			case 409: return "Conflict";
			case 410: return "Gone";
			case 413: return "Payload Too Large";
			case 415: return "Unsupported Media Type";
			case 429: return "Rate Limit Exceeded";
			case 500: return "Server Error";
			case 502: return "Bad Gateway";
			case 503: return "Service Unavailable";
			case 504: return "Gateway Timeout";
			default:  return "Paymos API Error";
		}
	}

	/**
	 * Constructs and validates a canonical RFC 9457 Problem Details struct.
	 */
	public struct function create(
		required numeric status,
		string type = "about:blank",
		string title = "",
		string detail = "",
		string code = "",
		string field = "",
		string traceId = "",
		array errors = []
	) {
		var statusInt = int( arguments.status );
		if ( statusInt < 400 || statusInt > 599 ) {
			throw( type = "Paymos.ValidationError", message = "RFC 9457 ProblemDetails status must be between 400 and 599." );
		}
		if ( !isValidTypeUri( arguments.type ) ) {
			throw(
				type = "Paymos.ValidationError",
				message = "RFC 9457 ProblemDetails type must be 'about:blank' or a safe https://paymos.io/... URI."
			);
		}
		if ( len( arguments.code ) && !isSafeCode( arguments.code ) ) {
			throw(
				type = "Paymos.ValidationError",
				message = "Problem code must match ^[a-z0-9_.-]{1,64}$ without credential prefixes."
			);
		}
		if ( arrayLen( arguments.errors ) > this.MAX_FIELD_ERRORS ) {
			throw(
				type = "Paymos.ValidationError",
				message = "ProblemDetails errors cannot exceed " & this.MAX_FIELD_ERRORS & " entries."
			);
		}

		var validatedErrors = [];
		for ( var item in arguments.errors ) {
			if ( !isStruct( item )
				|| !structKeyExists( item, "code" )
				|| !isSafeCode( item[ "code" ] )
				|| !structKeyExists( item, "message" )
				|| !isSimpleValue( item[ "message" ] ) ) {
				throw( type = "Paymos.ValidationError", message = "Invalid field error entry in ProblemDetails." );
			}
			var fe = structNew( "ordered" );
			fe[ "code" ] = javaCast( "string", item[ "code" ] );
			if ( structKeyExists( item, "field" ) && !isNull( item[ "field" ] ) && len( trim( javaCast( "string", item[ "field" ] ) ) ) ) {
				fe[ "field" ] = redactAndTruncate( javaCast( "string", item[ "field" ] ), 128 );
			}
			fe[ "message" ] = redactAndTruncate( javaCast( "string", item[ "message" ] ), 240 );
			arrayAppend( validatedErrors, fe );
		}

		var safeTitle = len( arguments.title ) ? redactAndTruncate( arguments.title, 160 ) : defaultTitleForStatus( statusInt );
		var safeDetail = len( arguments.detail ) ? redactAndTruncate( arguments.detail, this.MAX_TEXT_LENGTH ) : safeTitle;

		var body = structNew( "ordered" );
		body[ "type" ] = javaCast( "string", arguments.type );
		body[ "title" ] = safeTitle;
		body[ "status" ] = javaCast( "int", statusInt );
		body[ "detail" ] = safeDetail;
		if ( len( arguments.code ) ) {
			body[ "code" ] = javaCast( "string", arguments.code );
		}
		if ( len( arguments.field ) ) {
			body[ "field" ] = redactAndTruncate( arguments.field, 128 );
		}
		if ( len( arguments.traceId ) ) {
			body[ "trace_id" ] = redactAndTruncate( arguments.traceId, 128 );
		}
		body[ "errors" ] = validatedErrors;
		return body;
	}

	/**
	 * Builds a sanitized local RFC 9457 Problem Details payload for HTTP error responses.
	 */
	public struct function localError(
		required numeric status,
		string code = "",
		string title = "",
		string detail = ""
	) {
		var statusInt = int( arguments.status );
		if ( statusInt < 400 || statusInt > 599 ) {
			throw( type = "Paymos.ValidationError", message = "RFC 9457 ProblemDetails status must be between 400 and 599." );
		}
		var safeCode = isSafeCode( arguments.code ) ? javaCast( "string", arguments.code ) : defaultCodeForStatus( statusInt );
		var cleanedTitle = len( arguments.title ) ? redactAndTruncate( arguments.title, 160 ) : "";
		var cleanedDetail = len( arguments.detail ) ? redactAndTruncate( arguments.detail, this.MAX_TEXT_LENGTH ) : "";
		var safeTitle = len( cleanedTitle ) ? cleanedTitle : defaultTitleForStatus( statusInt );
		var safeDetail = len( cleanedDetail ) ? cleanedDetail : safeTitle;
		return create(
			status = statusInt,
			type   = typeUri( safeCode ),
			title  = safeTitle,
			detail = safeDetail,
			code   = safeCode,
			errors = []
		);
	}

	/**
	 * Strictly parses a raw RFC 9457 JSON body. Returns a ProblemDetails struct on success,
	 * or an empty struct {} if invalid, oversized, or mismatched against expectedHttpStatus.
	 * NEVER promotes or indexes the first item of errors to top-level detail, code, or field.
	 */
	public struct function parseStrict(
		required any rawBody,
		numeric expectedHttpStatus = 0,
		array activeSecrets = []
	) {
		if ( isNull( arguments.rawBody ) || !isSimpleValue( arguments.rawBody ) ) {
			return {};
		}
		var s = javaCast( "string", arguments.rawBody );
		if ( !len( trim( s ) ) || len( s ) > this.MAX_BODY_BYTES ) {
			return {};
		}
		if ( arrayLen( utf8Bytes( s ) ) > this.MAX_BODY_BYTES ) {
			return {};
		}
		var expectStatus = int( arguments.expectedHttpStatus );
		if ( expectStatus != 0 && ( expectStatus < 400 || expectStatus > 599 ) ) {
			return {};
		}
		var parsed = parseJsonObjectSafe( s );
		if ( !parsed.ok ) {
			return {};
		}
		var map = parsed.data;

		var bodyStatus = 0;
		if ( structKeyExists( map, "status" ) && !isNull( map[ "status" ] ) ) {
			var parsedInt = extractStrictInt( map[ "status" ] );
			if ( !parsedInt.ok || parsedInt.value < 400 || parsedInt.value > 599 ) {
				return {};
			}
			bodyStatus = parsedInt.value;
			if ( expectStatus != 0 && bodyStatus != expectStatus ) {
				return {};
			}
		}
		var resolvedStatus = bodyStatus != 0 ? bodyStatus : expectStatus;
		if ( resolvedStatus < 400 || resolvedStatus > 599 ) {
			return {};
		}

		var resolvedType = "about:blank";
		if ( structKeyExists( map, "type" ) && !isNull( map[ "type" ] ) ) {
			if ( !isStrictString( map[ "type" ] ) || !isValidTypeUri( map[ "type" ], arguments.activeSecrets ) ) {
				return {};
			}
			resolvedType = javaCast( "string", map[ "type" ] );
		}

		var resolvedCode = "";
		if ( structKeyExists( map, "code" ) && !isNull( map[ "code" ] ) ) {
			if ( !isStrictString( map[ "code" ] ) || !isSafeCode( map[ "code" ], arguments.activeSecrets ) ) {
				return {};
			}
			resolvedCode = javaCast( "string", map[ "code" ] );
		}

		var rawTitle = getStrictStringField( map, "title" );
		var rawDetail = getStrictStringField( map, "detail" );
		var rawField = getStrictStringField( map, "field" );
		var rawTraceId = getStrictStringField( map, "trace_id" );

		var cleanedTitle = len( rawTitle ) ? redactAndTruncate( rawTitle, 160, arguments.activeSecrets ) : "";
		var cleanedDetail = len( rawDetail ) ? redactAndTruncate( rawDetail, this.MAX_TEXT_LENGTH, arguments.activeSecrets ) : "";
		var cleanedField = len( rawField ) ? redactAndTruncate( rawField, 128, arguments.activeSecrets ) : "";
		var cleanedTraceId = len( rawTraceId ) ? redactAndTruncate( rawTraceId, 128, arguments.activeSecrets ) : "";

		var fieldErrors = [];
		if ( structKeyExists( map, "errors" ) && !isNull( map[ "errors" ] ) ) {
			if ( !isArray( map[ "errors" ] ) ) {
				return {};
			}
			for ( var item in map[ "errors" ] ) {
				if ( arrayLen( fieldErrors ) >= this.MAX_FIELD_ERRORS ) {
					break;
				}
				if ( !isStruct( item ) ) {
					return {};
				}
				var eCode = getStrictStringField( item, "code" );
				var eMsg = getStrictStringField( item, "message" );
				if ( !len( eCode ) || !len( eMsg ) || !isSafeCode( eCode, arguments.activeSecrets ) ) {
					return {};
				}
				var hasErrField = structKeyExists( item, "field" ) && !isNull( item[ "field" ] );
				if ( hasErrField && !isStrictString( item[ "field" ] ) ) {
					return {};
				}
				var cleanedMsg = redactAndTruncate( eMsg, 240, arguments.activeSecrets );
				if ( !len( cleanedMsg ) ) {
					return {};
				}
				var fe = structNew( "ordered" );
				fe[ "code" ] = eCode;
				if ( hasErrField ) {
					var cleanedErrField = redactAndTruncate( javaCast( "string", item[ "field" ] ), 128, arguments.activeSecrets );
					if ( len( cleanedErrField ) ) {
						fe[ "field" ] = cleanedErrField;
					}
				}
				fe[ "message" ] = cleanedMsg;
				arrayAppend( fieldErrors, fe );
			}
		}

		var hasMarker = len( cleanedTitle ) || len( cleanedDetail ) || len( resolvedCode ) || arrayLen( fieldErrors ) > 0;
		if ( !hasMarker ) {
			return {};
		}

		// Preserve top-level title/detail/code/field independently of fieldErrors.
		var safeTitle = len( cleanedTitle ) ? cleanedTitle : defaultTitleForStatus( resolvedStatus );
		var safeDetail = len( cleanedDetail ) ? cleanedDetail : safeTitle;

		var result = structNew( "ordered" );
		result[ "type" ] = resolvedType;
		result[ "title" ] = safeTitle;
		result[ "status" ] = javaCast( "int", resolvedStatus );
		result[ "detail" ] = safeDetail;
		if ( len( resolvedCode ) ) {
			result[ "code" ] = resolvedCode;
		}
		if ( len( cleanedField ) ) {
			result[ "field" ] = cleanedField;
		}
		if ( len( cleanedTraceId ) ) {
			result[ "trace_id" ] = cleanedTraceId;
		}
		result[ "errors" ] = fieldErrors;
		return result;
	}

	/**
	 * Parses an HTTP error body as RFC 9457 ProblemDetails or builds a fixed safe fallback summary
	 * without ever leaking raw HTML/text, secrets, or promoting field error entries.
	 */
	public struct function parseOrFallback(
		required numeric httpStatus,
		any rawBody = "",
		array activeSecrets = []
	) {
		var statusInt = int( arguments.httpStatus );
		var baseStatus = ( statusInt >= 400 && statusInt <= 599 ) ? statusInt : 502;

		if ( !isNull( arguments.rawBody ) && isSimpleValue( arguments.rawBody ) ) {
			var s = javaCast( "string", arguments.rawBody );
			if ( len( trim( s ) ) && len( s ) <= this.MAX_BODY_BYTES && arrayLen( utf8Bytes( s ) ) <= this.MAX_BODY_BYTES ) {
				var strictRes = parseStrict( s, baseStatus, arguments.activeSecrets );
				if ( !structIsEmpty( strictRes ) ) {
					return strictRes;
				}
				var parsed = parseJsonObjectSafe( s );
				if ( parsed.ok ) {
					var map = parsed.data;
					var rawTitle = getStrictStringField( map, "title" );
					var rawDetail = getStrictStringField( map, "detail" );
					var rawCode = getStrictStringField( map, "code" );
					var rawType = getStrictStringField( map, "type" );
					var rawField = getStrictStringField( map, "field" );
					var rawTraceId = getStrictStringField( map, "trace_id" );

					var cleanedTitle = len( rawTitle ) ? redactAndTruncate( rawTitle, 160, arguments.activeSecrets ) : "";
					var cleanedDetail = len( rawDetail ) ? redactAndTruncate( rawDetail, this.MAX_TEXT_LENGTH, arguments.activeSecrets ) : "";
					var cleanedField = len( rawField ) ? redactAndTruncate( rawField, 128, arguments.activeSecrets ) : "";
					var cleanedTraceId = len( rawTraceId ) ? redactAndTruncate( rawTraceId, 128, arguments.activeSecrets ) : "";

					var fieldErrors = [];
					if ( structKeyExists( map, "errors" ) && !isNull( map[ "errors" ] ) && isArray( map[ "errors" ] ) ) {
						for ( var item in map[ "errors" ] ) {
							if ( arrayLen( fieldErrors ) >= this.MAX_FIELD_ERRORS ) {
								break;
							}
							if ( isStruct( item ) ) {
								var eCode = getStrictStringField( item, "code" );
								var eField = getStrictStringField( item, "field" );
								var eMsg = getStrictStringField( item, "message" );
								if ( len( eCode ) && len( eMsg ) ) {
									var cleanedMsg = redactAndTruncate( eMsg, 240, arguments.activeSecrets );
									if ( len( cleanedMsg ) ) {
										var safeErrCode = isSafeCode( eCode, arguments.activeSecrets ) ? eCode : defaultCodeForStatus( baseStatus );
										var fe = structNew( "ordered" );
										fe[ "code" ] = safeErrCode;
										if ( len( eField ) ) {
											var cleanedErrField = redactAndTruncate( eField, 128, arguments.activeSecrets );
											if ( len( cleanedErrField ) ) {
												fe[ "field" ] = cleanedErrField;
											}
										}
										fe[ "message" ] = cleanedMsg;
										arrayAppend( fieldErrors, fe );
									}
								}
							}
						}
					}

					var hasUsable = len( cleanedTitle )
						|| len( cleanedDetail )
						|| isSafeCode( rawCode, arguments.activeSecrets )
						|| arrayLen( fieldErrors ) > 0;
					if ( hasUsable ) {
						var safeCode = isSafeCode( rawCode, arguments.activeSecrets ) ? rawCode : defaultCodeForStatus( baseStatus );
						var safeType = isValidTypeUri( rawType, arguments.activeSecrets ) ? rawType : typeUri( safeCode );
						var safeTitle = len( cleanedTitle ) ? cleanedTitle : defaultTitleForStatus( baseStatus );
						var safeDetail = len( cleanedDetail ) ? cleanedDetail : safeTitle;

						var out = structNew( "ordered" );
						out[ "type" ] = safeType;
						out[ "title" ] = safeTitle;
						out[ "status" ] = javaCast( "int", baseStatus );
						out[ "detail" ] = safeDetail;
						out[ "code" ] = safeCode;
						if ( len( cleanedField ) ) {
							out[ "field" ] = cleanedField;
						}
						if ( len( cleanedTraceId ) ) {
							out[ "trace_id" ] = cleanedTraceId;
						}
						out[ "errors" ] = fieldErrors;
						return out;
					}
				}
			}
		}

		var fallbackCode = defaultCodeForStatus( baseStatus );
		var fallbackTitle = defaultTitleForStatus( baseStatus );
		return create(
			status = baseStatus,
			type   = typeUri( fallbackCode ),
			title  = fallbackTitle,
			detail = "Paymos API returned HTTP " & baseStatus & " (" & fallbackTitle & ").",
			code   = fallbackCode,
			errors = []
		);
	}

	/**
	 * Serializes a ProblemDetails struct to compact RFC 9457 JSON omitting empty optional fields.
	 */
	public string function toJson( required struct problem ) {
		var wire = structNew( "ordered" );
		wire[ "type" ] = structKeyExists( arguments.problem, "type" ) ? arguments.problem[ "type" ] : "about:blank";
		wire[ "title" ] = structKeyExists( arguments.problem, "title" ) ? arguments.problem[ "title" ] : "";
		wire[ "status" ] = javaCast( "int", structKeyExists( arguments.problem, "status" ) ? int( arguments.problem[ "status" ] ) : 500 );
		wire[ "detail" ] = structKeyExists( arguments.problem, "detail" ) ? arguments.problem[ "detail" ] : "";
		if ( structKeyExists( arguments.problem, "code" ) && !isNull( arguments.problem[ "code" ] ) && len( arguments.problem[ "code" ] ) ) {
			wire[ "code" ] = arguments.problem[ "code" ];
		}
		if ( structKeyExists( arguments.problem, "field" ) && !isNull( arguments.problem[ "field" ] ) && len( arguments.problem[ "field" ] ) ) {
			wire[ "field" ] = arguments.problem[ "field" ];
		}
		if ( structKeyExists( arguments.problem, "trace_id" ) && !isNull( arguments.problem[ "trace_id" ] ) && len( arguments.problem[ "trace_id" ] ) ) {
			wire[ "trace_id" ] = arguments.problem[ "trace_id" ];
		}
		if ( structKeyExists( arguments.problem, "errors" ) && isArray( arguments.problem[ "errors" ] ) && arrayLen( arguments.problem[ "errors" ] ) > 0 ) {
			wire[ "errors" ] = arguments.problem[ "errors" ];
		}
		return encodeJson( wire );
	}

	/**
	 * Formats a safe single-line summary preserving top-level status, code, detail, and field
	 * without promoting any item from errors.
	 */
	public string function toSafeSummary( required struct problem ) {
		var sb = createObject( "java", "java.lang.StringBuilder" ).init();
		sb.append( "HTTP " ).append( javaCast( "string", int( arguments.problem[ "status" ] ) ) ).append( " " );
		if ( structKeyExists( arguments.problem, "code" ) && len( trim( arguments.problem[ "code" ] ) ) ) {
			sb.append( "[" ).append( javaCast( "string", arguments.problem[ "code" ] ) ).append( "] " );
		}
		if ( structKeyExists( arguments.problem, "detail" ) && len( trim( arguments.problem[ "detail" ] ) ) ) {
			sb.append( javaCast( "string", arguments.problem[ "detail" ] ) );
		} else if ( structKeyExists( arguments.problem, "title" ) && len( trim( arguments.problem[ "title" ] ) ) ) {
			sb.append( javaCast( "string", arguments.problem[ "title" ] ) );
		} else {
			sb.append( "Request failed." );
		}
		if ( structKeyExists( arguments.problem, "field" ) && len( trim( arguments.problem[ "field" ] ) ) ) {
			sb.append( " (field: " ).append( javaCast( "string", arguments.problem[ "field" ] ) ).append( ")" );
		} else if ( structKeyExists( arguments.problem, "errors" ) && isArray( arguments.problem[ "errors" ] ) && arrayLen( arguments.problem[ "errors" ] ) > 0 ) {
			var cnt = arrayLen( arguments.problem[ "errors" ] );
			sb.append( " (" ).append( javaCast( "string", cnt ) ).append( cnt == 1 ? " field error)" : " field errors)" );
		}
		return sb.toString();
	}

	/**
	 * Deterministic RFC 8259 JSON encoder preserving exact string values (never converting
	 * decimal strings like "10.00" into numbers) and exact lowercase struct keys.
	 */
	public string function encodeJson( required any value ) {
		var sb = createObject( "java", "java.lang.StringBuilder" ).init();
		writeJsonValue( sb, arguments.value );
		return sb.toString();
	}

	// =========================================================================
	// O(N) Fail-Closed Secret Redactor & Surrogate-Safe Truncator
	// =========================================================================

	/**
	 * Fail-closed O(N) secret redactor handling raw secrets, multi-pass %XX percent-encoding,
	 * JSON \u00XX, extended \u{...}, \xXX, \b/\f/\n/\r/\t and double-escaped sequences,
	 * control-byte prefixes (%0A/%09), HMAC-SHA256 tokens (space, tab, \v, \f, +, %09, %20),
	 * Bearer/Basic tokens, and t=...,v1=... webhook digests.
	 */
	public string function redactSecrets( any text = "", array explicitSecrets = [] ) {
		if ( isNull( arguments.text ) || !isSimpleValue( arguments.text ) ) {
			return "";
		}
		var s = javaCast( "string", arguments.text );
		if ( !len( s ) ) {
			return "";
		}
		var expanded = expandExplicitSecrets( arguments.explicitSecrets );

		// Collect ALL raw (pass 0) and multi-pass decoded (passes 1..6) spans against the
		// UNMUTATED original input BEFORE applying replacements so Pass-0 prefix matching
		// never blinds Pass-1+ full-token matching on partially escaped secrets.
		var cur = identityMapped( s );
		var allSpans = [];
		collectMappedSensitiveSpans( cur, expanded, allSpans );

		for ( var pass = 1; pass <= this.MAX_DECODE_PASSES; pass++ ) {
			if ( !hasDecodableEscape( cur.text ) ) {
				break;
			}
			var next = decodeOnceMapped( cur );
			if ( compare( next.text, cur.text ) == 0 ) {
				break;
			}
			collectMappedSensitiveSpans( next, expanded, allSpans );
			cur = next;
		}

		// Deeply nested escape evasion (> MAX_DECODE_PASSES) fails closed
		if ( hasDecodableEscape( cur.text ) ) {
			var probe = decodeOnceMapped( cur );
			if ( compare( probe.text, cur.text ) != 0 ) {
				return this.REDACTED;
			}
		}

		var result = arrayLen( allSpans ) > 0 ? applySpans( s, allSpans ) : s;
		if ( arrayLen( allSpans ) > 0 ) {
			// One raw sweep in case span replacement opened an adjacent boundary
			result = redactRawOnce( result, expanded );
		}

		// Fail-closed post-check: no remaining unredacted secret or deep escape evasion (> 6 passes)
		if ( containsUnredactedSensitiveMaterial( result, expanded ) ) {
			return this.REDACTED;
		}
		return result;
	}

	/**
	 * Strips ANSI CSI/OSC escape sequences and C0/DEL/C1/U+2028/U+2029 control characters in O(N).
	 */
	public string function scrubControlChars( any text = "" ) {
		if ( isNull( arguments.text ) || !isSimpleValue( arguments.text ) ) {
			return "";
		}
		var jStr = javaCast( "string", arguments.text );
		var n = jStr.length();
		if ( n == 0 ) {
			return "";
		}
		var out = createObject( "java", "java.lang.StringBuilder" ).init( javaCast( "int", n ) );
		var i = 0;
		while ( i < n ) {
			var code = charCodeAt( jStr, i );
			if ( code == 27 && i + 1 < n ) {
				var nextCode = charCodeAt( jStr, i + 1 );
				if ( nextCode == 91 ) {
					// ANSI CSI: ESC [ params intermediates final
					var j = i + 2;
					while ( j < n && charCodeAt( jStr, j ) >= 48 && charCodeAt( jStr, j ) <= 63 ) {
						j++;
					}
					while ( j < n && charCodeAt( jStr, j ) >= 32 && charCodeAt( jStr, j ) <= 47 ) {
						j++;
					}
					if ( j < n && charCodeAt( jStr, j ) >= 64 && charCodeAt( jStr, j ) <= 126 ) {
						i = j + 1;
						continue;
					}
				} else if ( nextCode == 93 ) {
					// ANSI OSC: ESC ] ... (BEL or ESC \)
					var k = i + 2;
					while ( k < n ) {
						var oc = charCodeAt( jStr, k );
						if ( oc == 7 ) {
							k++;
							break;
						}
						if ( oc == 27 && k + 1 < n && charCodeAt( jStr, k + 1 ) == 92 ) {
							k += 2;
							break;
						}
						k++;
					}
					i = k;
					continue;
				}
			}
			if ( code == 13 || code == 10 || code == 9 || code == 8232 || code == 8233 ) {
				out.append( " " );
			} else if ( !isDisallowedControlCode( code ) ) {
				out.append( jStr.substring( javaCast( "int", i ), javaCast( "int", i + 1 ) ) );
			}
			i++;
		}
		return out.toString();
	}

	/**
	 * Redacts secrets, scrubs ANSI/control characters, runs a final redaction guard, and truncates
	 * to at most maxChars UTF-16 code units without EVER splitting [REDACTED] or a UTF-16 surrogate pair.
	 */
	public string function redactAndTruncate( any text = "", required numeric maxChars, array explicitSecrets = [] ) {
		var limit = int( arguments.maxChars );
		if ( limit <= 0 || isNull( arguments.text ) || !isSimpleValue( arguments.text ) ) {
			return "";
		}
		var raw = javaCast( "string", arguments.text );
		if ( !len( raw ) ) {
			return "";
		}
		var redacted = redactSecrets( raw, arguments.explicitSecrets );
		var scrubbed = scrubControlChars( redacted );
		var sanitized = trim( redactSecrets( scrubbed, arguments.explicitSecrets ) );
		var jSan = javaCast( "string", sanitized );
		var sanLen = jSan.length();
		if ( sanLen <= limit ) {
			return sanitized;
		}

		var ellipsis = limit >= 3 ? "..." : "";
		var budget = limit - len( ellipsis );
		var cut = min( budget, sanLen );

		// Never split an occurrence of "[REDACTED]"
		cut = backUpOutOfRedactedToken( jSan, cut );

		// Never split a UTF-16 surrogate pair
		if ( cut > 0 && isHighSurrogateCode( charCodeAt( jSan, cut - 1 ) ) ) {
			cut--;
		}

		var trimmedEnd = cut;
		if ( len( ellipsis ) ) {
			while ( trimmedEnd > 0 && charCodeAt( jSan, trimmedEnd - 1 ) == 32 ) {
				trimmedEnd--;
			}
		}
		if ( trimmedEnd <= 0 ) {
			return ellipsis;
		}
		return jSan.substring( javaCast( "int", 0 ), javaCast( "int", trimmedEnd ) ) & ellipsis;
	}

	/**
	 * Returns a non-sensitive masked API key suitable for logs (e.g., pk_test_****).
	 */
	public string function maskKey( any key = "" ) {
		if ( isNull( arguments.key ) || !isSimpleValue( arguments.key ) ) {
			return "(not configured)";
		}
		var s = javaCast( "string", arguments.key );
		if ( !len( trim( s ) ) ) {
			return "(not configured)";
		}
		if ( containsControlChar( s ) || containsUnpairedSurrogate( s ) ) {
			return "(invalid)";
		}
		var trimmed = trim( s );
		for ( var prefix in variables.credentialPrefixes ) {
			if ( len( trimmed ) >= len( prefix ) && compareNoCase( left( trimmed, len( prefix ) ), prefix ) == 0 ) {
				return left( trimmed, len( prefix ) ) & "****";
			}
		}
		var jTrim = javaCast( "string", trimmed );
		var prefixLen = min( 4, jTrim.length() );
		if ( prefixLen > 0 && isHighSurrogateCode( charCodeAt( jTrim, prefixLen - 1 ) ) ) {
			prefixLen--;
		}
		if ( prefixLen <= 0 ) {
			return "****";
		}
		return jTrim.substring( javaCast( "int", 0 ), javaCast( "int", prefixLen ) ) & "****";
	}

	public boolean function containsAnchoredSecretPrefix( any value = "" ) {
		if ( isNull( arguments.value ) || !isSimpleValue( arguments.value ) ) {
			return false;
		}
		var s = javaCast( "string", arguments.value );
		if ( !len( s ) ) {
			return false;
		}
		return variables.anchoredSecretPrefixPattern.matcher( s ).find();
	}

	public boolean function containsControlChar( any value = "" ) {
		if ( isNull( arguments.value ) || !isSimpleValue( arguments.value ) ) {
			return false;
		}
		var jStr = javaCast( "string", arguments.value );
		var n = jStr.length();
		for ( var i = 0; i < n; i++ ) {
			if ( isDisallowedControlCode( charCodeAt( jStr, i ) ) ) {
				return true;
			}
		}
		return false;
	}

	public boolean function containsWhitespaceOrControl( any value = "" ) {
		if ( isNull( arguments.value ) || !isSimpleValue( arguments.value ) ) {
			return false;
		}
		var jStr = javaCast( "string", arguments.value );
		var n = jStr.length();
		for ( var i = 0; i < n; i++ ) {
			var code = charCodeAt( jStr, i );
			if ( code == 32 || isDisallowedControlCode( code ) || variables.jCharacter.isWhitespace( javaCast( "int", code ) ) ) {
				return true;
			}
		}
		return false;
	}

	public boolean function containsUnpairedSurrogate( any value = "" ) {
		if ( isNull( arguments.value ) || !isSimpleValue( arguments.value ) ) {
			return false;
		}
		var jStr = javaCast( "string", arguments.value );
		var n = jStr.length();
		var i = 0;
		while ( i < n ) {
			var code = charCodeAt( jStr, i );
			if ( isHighSurrogateCode( code ) ) {
				if ( i + 1 >= n || !isLowSurrogateCode( charCodeAt( jStr, i + 1 ) ) ) {
					return true;
				}
				i += 2;
			} else if ( isLowSurrogateCode( code ) ) {
				return true;
			} else {
				i += 1;
			}
		}
		return false;
	}

	public boolean function isPrintableAsciiOnly( any value = "" ) {
		if ( isNull( arguments.value ) || !isSimpleValue( arguments.value ) ) {
			return false;
		}
		var jStr = javaCast( "string", arguments.value );
		var n = jStr.length();
		for ( var i = 0; i < n; i++ ) {
			var code = charCodeAt( jStr, i );
			if ( code < 33 || code > 126 ) {
				return false;
			}
		}
		return true;
	}

	// =========================================================================
	// Internal Redaction Engine (Guaranteed Linear O(N), Zero Regex Backtracking)
	// =========================================================================

	private string function redactRawOnce( required string text, required array expandedExplicit ) {
		var result = arguments.text;
		for ( var variant in arguments.expandedExplicit ) {
			if ( find( variant, result ) > 0 ) {
				result = replace( result, variant, this.REDACTED, "all" );
			}
		}
		var spans = [];
		appendSpans( spans, findHmacTokenSpans( result ) );
		appendSpans( spans, findBearerBasicTokenSpans( result ) );
		appendSpans( spans, findV1HexSpans( result ) );
		appendSpans( spans, findCredentialPrefixSpans( result ) );
		if ( arrayLen( spans ) == 0 ) {
			return result;
		}
		return applySpans( result, spans );
	}

	private boolean function containsUnredactedSensitiveMaterial( required string text, required array expandedExplicit ) {
		if ( compare( redactRawOnce( arguments.text, arguments.expandedExplicit ), arguments.text ) != 0 ) {
			return true;
		}
		if ( !hasDecodableEscape( arguments.text ) ) {
			return false;
		}
		var cur = identityMapped( arguments.text );
		for ( var pass = 1; pass <= this.MAX_DECODE_PASSES; pass++ ) {
			if ( !hasDecodableEscape( cur.text ) ) {
				return false;
			}
			var next = decodeOnceMapped( cur );
			if ( compare( next.text, cur.text ) == 0 ) {
				return false;
			}
			var found = [];
			collectMappedSensitiveSpans( next, arguments.expandedExplicit, found );
			if ( arrayLen( found ) > 0 ) {
				return true;
			}
			cur = next;
		}
		return hasDecodableEscape( cur.text ) && compare( decodeOnceMapped( cur ).text, cur.text ) != 0;
	}

	private void function collectMappedSensitiveSpans(
		required struct mapped,
		required array expandedExplicit,
		required array outOriginalSpans
	) {
		var s = arguments.mapped.text;
		var jStr = javaCast( "string", s );
		var n = jStr.length();
		if ( n == 0 ) {
			return;
		}
		var os = arguments.mapped.origStart;
		var oe = arguments.mapped.origEnd;

		// 1. Explicit secrets
		for ( var variant in arguments.expandedExplicit ) {
			var jVar = javaCast( "string", variant );
			var vLen = jVar.length();
			var pos = jStr.indexOf( jVar );
			while ( pos >= 0 ) {
				var endPos = pos + vLen;
				arrayAppend( arguments.outOriginalSpans, { "start": os[ pos + 1 ], "end": oe[ endPos ] } );
				pos = jStr.indexOf( jVar, javaCast( "int", endPos ) );
			}
		}

		// 2. HMAC-SHA256 key:sig (space, tab, \v, \f, +, CR/LF)
		for ( var sp1 in findHmacTokenSpans( s ) ) {
			arrayAppend( arguments.outOriginalSpans, { "start": os[ sp1.start + 1 ], "end": oe[ sp1.end ] } );
		}

		// 3. Bearer / Basic credentials (preserving Basic realm="..." and plain prose)
		for ( var spAuth in findBearerBasicTokenSpans( s ) ) {
			arrayAppend( arguments.outOriginalSpans, { "start": os[ spAuth.start + 1 ], "end": oe[ spAuth.end ] } );
		}

		// 4. v1=<hex> (including inside t=...,v1=...)
		for ( var sp2 in findV1HexSpans( s ) ) {
			arrayAppend( arguments.outOriginalSpans, { "start": os[ sp2.start + 1 ], "end": oe[ sp2.end ] } );
		}

		// 5. Paymos credential prefixes
		for ( var sp3 in findCredentialPrefixSpans( s ) ) {
			arrayAppend( arguments.outOriginalSpans, { "start": os[ sp3.start + 1 ], "end": oe[ sp3.end ] } );
		}
	}

	private struct function identityMapped( required string s ) {
		var jStr = javaCast( "string", arguments.s );
		var n = jStr.length();
		var os = [];
		var oe = [];
		if ( n > 0 ) {
			arrayResize( os, n );
			arrayResize( oe, n );
			for ( var i = 0; i < n; i++ ) {
				os[ i + 1 ] = i;
				oe[ i + 1 ] = i + 1;
			}
		}
		return { "text": arguments.s, "origStart": os, "origEnd": oe };
	}

	private boolean function hasDecodableEscape( required string s ) {
		var jStr = javaCast( "string", arguments.s );
		var n = jStr.length();
		for ( var i = 0; i < n; i++ ) {
			var c = charCodeAt( jStr, i );
			if ( c == 37 && isValidPercentAt( jStr, i ) ) {
				return true;
			}
			if ( c == 92 && i + 1 < n ) {
				var nxt = charCodeAt( jStr, i + 1 );
				if ( nxt == 47 || nxt == 34 || nxt == 110 || nxt == 114 || nxt == 116 || nxt == 98 || nxt == 102 ) {
					// \/, \", \n, \r, \t, \b, \f
					return true;
				}
				if ( ( nxt == 120 || nxt == 88 ) && isTwoHexAt( jStr, i + 2 ) ) {
					// \xXX
					return true;
				}
				if ( ( nxt == 117 || nxt == 85 ) && ( isFourHexAt( jStr, i + 2 ) || findBraceUnicodeEnd( jStr, i + 2 ) > 0 ) ) {
					// \uXXXX or \u{...}
					return true;
				}
				if ( nxt == 92 && i + 2 < n ) {
					var nxt2 = charCodeAt( jStr, i + 2 );
					if ( ( nxt2 == 117 || nxt2 == 85 ) && ( isFourHexAt( jStr, i + 3 ) || findBraceUnicodeEnd( jStr, i + 3 ) > 0 ) ) {
						// \\uXXXX or \\u{...}
						return true;
					}
					if ( ( nxt2 == 120 || nxt2 == 88 ) && isTwoHexAt( jStr, i + 3 ) ) {
						// \\xXX
						return true;
					}
					if ( nxt2 == 110 || nxt2 == 114 || nxt2 == 116 || nxt2 == 98 || nxt2 == 102 ) {
						// \\n, \\r, \\t, \\b, \\f
						return true;
					}
				}
			}
		}
		return false;
	}

	private struct function decodeOnceMapped( required struct cur ) {
		var jStr = javaCast( "string", arguments.cur.text );
		var n = jStr.length();
		var inStart = arguments.cur.origStart;
		var inEnd = arguments.cur.origEnd;

		var out = createObject( "java", "java.lang.StringBuilder" ).init( javaCast( "int", n ) );
		var outStart = [];
		var outEnd = [];

		var i = 0;
		while ( i < n ) {
			var c = charCodeAt( jStr, i );

			// Case 1: Double-escaped \\uXXXX, \\u{...}, \\xXX, or \\n/\\r/\\t/\\b/\\f -> single \
			if ( c == 92 && i + 2 < n && charCodeAt( jStr, i + 1 ) == 92 ) {
				var n2 = charCodeAt( jStr, i + 2 );
				if ( ( ( n2 == 117 || n2 == 85 ) && ( isFourHexAt( jStr, i + 3 ) || findBraceUnicodeEnd( jStr, i + 3 ) > 0 ) )
					|| ( ( n2 == 120 || n2 == 88 ) && isTwoHexAt( jStr, i + 3 ) )
					|| n2 == 110 || n2 == 114 || n2 == 116 || n2 == 98 || n2 == 102 ) {
					out.append( "\" );
					arrayAppend( outStart, inStart[ i + 1 ] );
					arrayAppend( outEnd, inEnd[ i + 2 ] );
					i += 2;
					continue;
				}
			}

			// Case 2: Extended Unicode brace escape \u{H..HHHHHHHH}
			if ( c == 92 && i + 1 < n && ( charCodeAt( jStr, i + 1 ) == 117 || charCodeAt( jStr, i + 1 ) == 85 ) ) {
				var closeBrace = findBraceUnicodeEnd( jStr, i + 2 );
				if ( closeBrace > 0 ) {
					var hexSlice = jStr.substring( javaCast( "int", i + 3 ), javaCast( "int", closeBrace ) );
					var cp = parseHexIntSafe( hexSlice );
					var spanS = inStart[ i + 1 ];
					var spanE = inEnd[ closeBrace + 1 ];
					if ( cp >= 0 && cp <= 1114111 && !( cp >= 55296 && cp <= 57343 ) ) {
						var chars = variables.jCharacter.toChars( javaCast( "int", cp ) );
						for ( var chIdx = 1; chIdx <= arrayLen( chars ); chIdx++ ) {
							out.append( chars[ chIdx ] );
							arrayAppend( outStart, spanS );
							arrayAppend( outEnd, spanE );
						}
					} else {
						out.append( chr( 65533 ) );
						arrayAppend( outStart, spanS );
						arrayAppend( outEnd, spanE );
					}
					i = closeBrace + 1;
					continue;
				}
			}

			// Case 3: JSON Unicode escape \uXXXX (including surrogate pair \uD800..\uDFFF)
			if ( c == 92 && i + 1 < n && ( charCodeAt( jStr, i + 1 ) == 117 || charCodeAt( jStr, i + 1 ) == 85 ) && isFourHexAt( jStr, i + 2 ) ) {
				var codeUnit = parseHex4( jStr, i + 2 );
				if ( codeUnit >= 55296 && codeUnit <= 56319
					&& i + 11 < n
					&& charCodeAt( jStr, i + 6 ) == 92
					&& ( charCodeAt( jStr, i + 7 ) == 117 || charCodeAt( jStr, i + 7 ) == 85 )
					&& isFourHexAt( jStr, i + 8 ) ) {
					var lowUnit = parseHex4( jStr, i + 8 );
					if ( lowUnit >= 56320 && lowUnit <= 57343 ) {
						var spS = inStart[ i + 1 ];
						var spE = inEnd[ i + 12 ];
						out.append( chr( codeUnit ) ).append( chr( lowUnit ) );
						arrayAppend( outStart, spS );
						arrayAppend( outEnd, spE );
						arrayAppend( outStart, spS );
						arrayAppend( outEnd, spE );
						i += 12;
						continue;
					}
				}
				var emittedCode = ( codeUnit >= 55296 && codeUnit <= 57343 ) ? 65533 : codeUnit;
				out.append( chr( emittedCode ) );
				arrayAppend( outStart, inStart[ i + 1 ] );
				arrayAppend( outEnd, inEnd[ i + 6 ] );
				i += 6;
				continue;
			}

			// Case 4: Hex escape \xXX
			if ( c == 92 && i + 1 < n && ( charCodeAt( jStr, i + 1 ) == 120 || charCodeAt( jStr, i + 1 ) == 88 ) && isTwoHexAt( jStr, i + 2 ) ) {
				var xVal = bitOr( bitSHLN( hexDigitCode( charCodeAt( jStr, i + 2 ) ), 4 ), hexDigitCode( charCodeAt( jStr, i + 3 ) ) );
				out.append( chr( xVal ) );
				arrayAppend( outStart, inStart[ i + 1 ] );
				arrayAppend( outEnd, inEnd[ i + 4 ] );
				i += 4;
				continue;
			}

			// Case 5: JSON string escapes \/, \", \n, \r, \t, \b, \f
			if ( c == 92 && i + 1 < n ) {
				var esc = charCodeAt( jStr, i + 1 );
				if ( esc == 47 || esc == 34 || esc == 110 || esc == 114 || esc == 116 || esc == 98 || esc == 102 ) {
					var mappedChar = "/";
					if ( esc == 34 ) {
						mappedChar = '"';
					} else if ( esc == 110 ) {
						mappedChar = chr( 10 );
					} else if ( esc == 114 ) {
						mappedChar = chr( 13 );
					} else if ( esc == 116 ) {
						mappedChar = chr( 9 );
					} else if ( esc == 98 ) {
						mappedChar = chr( 8 );
					} else if ( esc == 102 ) {
						mappedChar = chr( 12 );
					}
					out.append( mappedChar );
					arrayAppend( outStart, inStart[ i + 1 ] );
					arrayAppend( outEnd, inEnd[ i + 2 ] );
					i += 2;
					continue;
				}
			}

			// Case 6: Percent escape %XX (exact 3-char span for ASCII bytes; UTF-8 run for >= 0x80)
			if ( c == 37 && isValidPercentAt( jStr, i ) ) {
				var byteVal = bitOr( bitSHLN( hexDigitCode( charCodeAt( jStr, i + 1 ) ), 4 ), hexDigitCode( charCodeAt( jStr, i + 2 ) ) );
				if ( byteVal < 128 ) {
					out.append( chr( byteVal ) );
					arrayAppend( outStart, inStart[ i + 1 ] );
					arrayAppend( outEnd, inEnd[ i + 3 ] );
					i += 3;
				} else {
					var runStart = i;
					var baos = createObject( "java", "java.io.ByteArrayOutputStream" ).init();
					while ( i < n && isValidPercentAt( jStr, i ) ) {
						var b = bitOr( bitSHLN( hexDigitCode( charCodeAt( jStr, i + 1 ) ), 4 ), hexDigitCode( charCodeAt( jStr, i + 2 ) ) );
						if ( b < 128 ) {
							break;
						}
						baos.write( javaCast( "int", b ) );
						i += 3;
					}
					var decodedRun = javaCast( "string", decodeUtf8Replace( baos.toByteArray() ) );
					var runS = inStart[ runStart + 1 ];
					var runE = inEnd[ i ];
					for ( var k = 0; k < decodedRun.length(); k++ ) {
						out.append( decodedRun.substring( javaCast( "int", k ), javaCast( "int", k + 1 ) ) );
						arrayAppend( outStart, runS );
						arrayAppend( outEnd, runE );
					}
				}
				continue;
			}

			// Case 7: Literal character
			out.append( jStr.substring( javaCast( "int", i ), javaCast( "int", i + 1 ) ) );
			arrayAppend( outStart, inStart[ i + 1 ] );
			arrayAppend( outEnd, inEnd[ i + 1 ] );
			i++;
		}

		return { "text": out.toString(), "origStart": outStart, "origEnd": outEnd };
	}

	private array function findHmacTokenSpans( required string text ) {
		var spans = [];
		var jStr = javaCast( "string", arguments.text );
		var n = jStr.length();
		if ( n < 15 ) {
			return spans;
		}
		var redactedLen = len( this.REDACTED );
		var i = 0;
		while ( i <= n - 11 ) {
			if ( !startsWithIgnoreCaseAscii( jStr, i, "HMAC-SHA256" ) ) {
				i++;
				continue;
			}
			if ( i > 0 && isAsciiAlnumCode( charCodeAt( jStr, i - 1 ) ) ) {
				i++;
				continue;
			}
			var wsStart = i + 11;
			var wsEnd = wsStart;
			// Allow space, tab, \v, \f, CR, LF, or form-encoded '+' between HMAC-SHA256 and key:sig
			while ( wsEnd < n ) {
				var wc = charCodeAt( jStr, wsEnd );
				if ( wc == 32 || wc == 9 || wc == 10 || wc == 11 || wc == 12 || wc == 13 || wc == 43 ) {
					wsEnd++;
				} else {
					break;
				}
			}
			if ( wsEnd == wsStart || wsEnd >= n ) {
				i = wsEnd;
				continue;
			}

			var keyStart = wsEnd;
			var keyEnd = keyStart;
			while ( keyEnd < n ) {
				if ( startsWithExact( jStr, keyEnd, this.REDACTED ) ) {
					keyEnd += redactedLen;
				} else if ( isHmacKeyCode( charCodeAt( jStr, keyEnd ) ) ) {
					keyEnd++;
				} else {
					break;
				}
			}
			if ( keyEnd == keyStart || keyEnd >= n || charCodeAt( jStr, keyEnd ) != 58 ) {
				i = wsEnd;
				continue;
			}

			var sigStart = keyEnd + 1;
			var sigEnd = sigStart;
			while ( sigEnd < n ) {
				if ( startsWithExact( jStr, sigEnd, this.REDACTED ) ) {
					sigEnd += redactedLen;
				} else {
					var sc = charCodeAt( jStr, sigEnd );
					if ( isHmacSigCode( sc ) ) {
						sigEnd++;
					} else if ( sc == 92 && sigEnd + 1 < n && charCodeAt( jStr, sigEnd + 1 ) == 47 ) {
						sigEnd += 2;
					} else {
						break;
					}
				}
			}
			if ( sigEnd == sigStart ) {
				i = sigStart;
				continue;
			}

			var coreEnd = sigEnd;
			while ( coreEnd > sigStart && isTrailingPunctCode( charCodeAt( jStr, coreEnd - 1 ) ) ) {
				coreEnd--;
			}
			if ( coreEnd == sigStart ) {
				i = sigEnd;
				continue;
			}

			arrayAppend( spans, { "start": keyStart, "end": coreEnd } );
			i = sigEnd;
		}
		return spans;
	}

	private array function findBearerBasicTokenSpans( required string text ) {
		var spans = [];
		var jStr = javaCast( "string", arguments.text );
		var n = jStr.length();
		if ( n < 14 ) {
			return spans;
		}
		var i = 0;
		while ( i <= n - 6 ) {
			if ( i > 0 && isAsciiAlnumCode( charCodeAt( jStr, i - 1 ) ) ) {
				i++;
				continue;
			}
			var schemeLen = 0;
			var isBasic = false;
			if ( startsWithIgnoreCaseAscii( jStr, i, "bearer" ) ) {
				schemeLen = 6;
			} else if ( startsWithIgnoreCaseAscii( jStr, i, "basic" ) ) {
				schemeLen = 5;
				isBasic = true;
			} else {
				i++;
				continue;
			}
			var wsStart = i + schemeLen;
			var wsEnd = wsStart;
			var plainSpaceOnly = true;
			// Allow space, tab, \v, \f, CR, LF, or form-encoded '+'
			while ( wsEnd < n ) {
				var wc = charCodeAt( jStr, wsEnd );
				if ( wc == 32 || wc == 9 || wc == 10 || wc == 11 || wc == 12 || wc == 13 || wc == 43 ) {
					if ( wc != 32 ) {
						plainSpaceOnly = false;
					}
					wsEnd++;
				} else {
					break;
				}
			}
			if ( wsEnd == wsStart || wsEnd >= n ) {
				i = wsEnd;
				continue;
			}
			if ( startsWithExact( jStr, wsEnd, this.REDACTED ) ) {
				i = wsEnd + len( this.REDACTED );
				continue;
			}
			// Preserve HTTP WWW-Authenticate challenge headers such as Basic realm="..."
			if ( isBasic && startsWithIgnoreCaseAscii( jStr, wsEnd, "realm=" ) ) {
				i = wsEnd + 6;
				continue;
			}

			var tokStart = wsEnd;
			var tokEnd = tokStart;
			while ( tokEnd < n ) {
				var tc = charCodeAt( jStr, tokEnd );
				if ( isAuthSchemeTokenCode( tc ) ) {
					tokEnd++;
				} else if ( tc == 92 && tokEnd + 1 < n && charCodeAt( jStr, tokEnd + 1 ) == 47 ) {
					tokEnd += 2;
				} else {
					break;
				}
			}
			var coreEnd = tokEnd;
			while ( coreEnd > tokStart && isTrailingPunctCode( charCodeAt( jStr, coreEnd - 1 ) ) ) {
				coreEnd--;
			}
			var tokLen = coreEnd - tokStart;
			var isPlainProseWord = plainSpaceOnly
				&& tokLen < 16
				&& isPureAsciiLetters( jStr, tokStart, coreEnd )
				&& isSingleCaseProseWord( jStr, tokStart, coreEnd );
			if ( tokLen >= 8 && !isPlainProseWord ) {
				arrayAppend( spans, { "start": tokStart, "end": coreEnd } );
				i = tokEnd;
			} else {
				i = max( tokEnd, wsEnd );
			}
		}
		return spans;
	}

	private array function findV1HexSpans( required string text ) {
		var spans = [];
		var jStr = javaCast( "string", arguments.text );
		var n = jStr.length();
		if ( n < 19 ) {
			return spans;
		}
		var i = 0;
		while ( i <= n - 3 ) {
			var c0 = charCodeAt( jStr, i );
			if ( ( c0 != 118 && c0 != 86 ) || charCodeAt( jStr, i + 1 ) != 49 ) {
				i++;
				continue;
			}
			if ( i > 0 ) {
				var prev = charCodeAt( jStr, i - 1 );
				if ( isAsciiAlnumCode( prev ) || prev == 95 ) {
					i += 2;
					continue;
				}
			}
			var p = i + 2;
			while ( p < n && ( charCodeAt( jStr, p ) == 32 || charCodeAt( jStr, p ) == 9 ) ) {
				p++;
			}
			if ( p >= n || charCodeAt( jStr, p ) != 61 ) {
				i += 2;
				continue;
			}
			p++;
			while ( p < n && ( charCodeAt( jStr, p ) == 32 || charCodeAt( jStr, p ) == 9 ) ) {
				p++;
			}
			var hexStart = p;
			while ( p < n && hexDigitCode( charCodeAt( jStr, p ) ) >= 0 ) {
				p++;
			}
			var hexLen = p - hexStart;
			var rightOk = ( p == n ) || !isAsciiAlnumCode( charCodeAt( jStr, p ) );
			if ( hexLen >= 32 || ( hexLen >= 16 && rightOk ) ) {
				arrayAppend( spans, { "start": hexStart, "end": p } );
				i = p;
			} else {
				i = max( p, i + 2 );
			}
		}
		return spans;
	}

	private array function findCredentialPrefixSpans( required string text ) {
		var spans = [];
		var jStr = javaCast( "string", arguments.text );
		var n = jStr.length();
		if ( n < 5 ) {
			return spans;
		}
		var i = 0;
		while ( i < n ) {
			if ( i > 0 && isAsciiAlnumCode( charCodeAt( jStr, i - 1 ) ) ) {
				i++;
				continue;
			}
			var matchedPrefix = matchCredentialPrefixAt( jStr, i );
			if ( !len( matchedPrefix ) ) {
				i++;
				continue;
			}
			var bodyStart = i + len( matchedPrefix );
			var bodyEnd = bodyStart;
			while ( bodyEnd < n ) {
				var ch = charCodeAt( jStr, bodyEnd );
				if ( isCredentialBodyCode( ch ) ) {
					bodyEnd++;
				} else if ( ch == 92 && bodyEnd + 1 < n && charCodeAt( jStr, bodyEnd + 1 ) == 47 ) {
					bodyEnd += 2;
				} else {
					break;
				}
			}

			var punctStart = bodyEnd;
			while ( punctStart > bodyStart && isTrailingPunctCode( charCodeAt( jStr, punctStart - 1 ) ) ) {
				punctStart--;
			}

			var starsStart = punctStart;
			while ( starsStart > bodyStart && charCodeAt( jStr, starsStart - 1 ) == 42 ) {
				starsStart--;
			}

			// Preserve masked placeholders such as "pk_test_****" or "pk_live_*" verbatim
			if ( starsStart == bodyStart ) {
				i = max( bodyEnd, bodyStart );
				continue;
			}

			arrayAppend( spans, { "start": i, "end": punctStart } );
			i = bodyEnd;
		}
		return spans;
	}

	private string function applySpans( required string input, required array spans ) {
		var jStr = javaCast( "string", arguments.input );
		var n = jStr.length();
		var valid = [];
		for ( var s in arguments.spans ) {
			if ( s.start >= 0 && s.end > s.start && s.end <= n ) {
				arrayAppend( valid, { "start": s.start, "end": s.end } );
			}
		}
		if ( arrayLen( valid ) == 0 ) {
			return arguments.input;
		}
		arraySort( valid, function( a, b ) {
			if ( a.start != b.start ) {
				return a.start < b.start ? -1 : 1;
			}
			if ( a.end != b.end ) {
				return a.end < b.end ? -1 : 1;
			}
			return 0;
		} );

		var merged = [];
		for ( var item in valid ) {
			if ( arrayLen( merged ) == 0 ) {
				arrayAppend( merged, item );
			} else {
				var last = merged[ arrayLen( merged ) ];
				if ( item.start <= last.end ) {
					if ( item.end > last.end ) {
						last.end = item.end;
					}
				} else {
					arrayAppend( merged, item );
				}
			}
		}

		var out = createObject( "java", "java.lang.StringBuilder" ).init( javaCast( "int", n ) );
		var cursor = 0;
		for ( var m in merged ) {
			if ( m.start > cursor ) {
				out.append( jStr.substring( javaCast( "int", cursor ), javaCast( "int", m.start ) ) );
			}
			out.append( this.REDACTED );
			cursor = m.end;
		}
		if ( cursor < n ) {
			out.append( jStr.substring( javaCast( "int", cursor ), javaCast( "int", n ) ) );
		}
		return out.toString();
	}

	private array function expandExplicitSecrets( required array explicitSecrets ) {
		var seen = {};
		var variants = [];
		for ( var raw in arguments.explicitSecrets ) {
			if ( isNull( raw ) || !isSimpleValue( raw ) ) {
				continue;
			}
			var s = javaCast( "string", raw );
			expandSingleSecret( seen, variants, s );
			var trimmed = trim( s );
			if ( compare( trimmed, s ) != 0 ) {
				expandSingleSecret( seen, variants, trimmed );
			}
		}
		arraySort( variants, function( a, b ) {
			var la = len( a );
			var lb = len( b );
			if ( la != lb ) {
				return la > lb ? -1 : 1;
			}
			return compare( a, b );
		} );
		return variants;
	}

	private void function expandSingleSecret( required struct seen, required array variants, required string base ) {
		if ( !isSafeExplicitSecret( arguments.base ) ) {
			return;
		}
		addSecretVariant( arguments.seen, arguments.variants, arguments.base );
		var jsonEsc = jsonEscapeRaw( arguments.base );
		addSecretVariant( arguments.seen, arguments.variants, jsonEsc );
		if ( find( "/", jsonEsc ) > 0 ) {
			addSecretVariant( arguments.seen, arguments.variants, replace( jsonEsc, "/", "\/", "all" ) );
		}
		if ( find( "/", arguments.base ) > 0 ) {
			addSecretVariant( arguments.seen, arguments.variants, replace( arguments.base, "/", "\/", "all" ) );
		}
		if ( !containsUnpairedSurrogate( arguments.base ) ) {
			var bytes = utf8Bytes( arguments.base );
			var pctUp = rfc3986EncodeBytes( bytes, true );
			var pctLo = rfc3986EncodeBytes( bytes, false );
			addSecretVariant( arguments.seen, arguments.variants, pctUp );
			addSecretVariant( arguments.seen, arguments.variants, pctLo );
			addSecretVariant( arguments.seen, arguments.variants, rfc3986EncodeBytes( utf8Bytes( pctUp ), true ) );
			addSecretVariant( arguments.seen, arguments.variants, rfc3986EncodeBytes( utf8Bytes( pctLo ), false ) );
		}
	}

	private void function addSecretVariant( required struct seen, required array variants, required string candidate ) {
		if ( !isSafeExplicitSecret( arguments.candidate ) ) {
			return;
		}
		// Exact case-sensitive deduplication
		var key = "k_" & len( arguments.candidate ) & "_" & hash( arguments.candidate, "SHA-256" );
		if ( !structKeyExists( arguments.seen, key ) ) {
			arguments.seen[ key ] = true;
			arrayAppend( arguments.variants, arguments.candidate );
		}
	}

	private boolean function isSafeExplicitSecret( required string candidate ) {
		if ( len( arguments.candidate ) < this.MIN_EXPLICIT_SECRET_LENGTH ) {
			return false;
		}
		return find( uCase( arguments.candidate ), variables.redactedUpper ) == 0;
	}

	private numeric function backUpOutOfRedactedToken( required any jStr, required numeric cut ) {
		var n = arguments.jStr.length();
		var c = int( arguments.cut );
		if ( c <= 0 || c >= n ) {
			return c;
		}
		var redLen = len( this.REDACTED );
		var searchStart = max( 0, c - redLen + 1 );
		var idx = arguments.jStr.indexOf( javaCast( "string", this.REDACTED ), javaCast( "int", searchStart ) );
		while ( idx >= 0 && idx < c ) {
			if ( idx + redLen > c ) {
				return idx;
			}
			idx = arguments.jStr.indexOf( javaCast( "string", this.REDACTED ), javaCast( "int", idx + redLen ) );
		}
		return c;
	}

	// =========================================================================
	// JSON Serialization & Strict Parsing Helpers
	// =========================================================================

	private void function writeJsonValue( required any sb, required any value ) {
		if ( isNull( arguments.value ) ) {
			arguments.sb.append( "null" );
			return;
		}
		if ( isArray( arguments.value ) ) {
			arguments.sb.append( "[" );
			var arrLen = arrayLen( arguments.value );
			for ( var i = 1; i <= arrLen; i++ ) {
				if ( i > 1 ) {
					arguments.sb.append( "," );
				}
				writeJsonValue( arguments.sb, arguments.value[ i ] );
			}
			arguments.sb.append( "]" );
			return;
		}
		if ( isStruct( arguments.value ) ) {
			arguments.sb.append( "{" );
			var keys = structKeyArray( arguments.value );
			var first = true;
			for ( var k in keys ) {
				if ( !first ) {
					arguments.sb.append( "," );
				}
				first = false;
				writeJsonString( arguments.sb, javaCast( "string", k ) );
				arguments.sb.append( ":" );
				if ( isNull( arguments.value[ k ] ) ) {
					arguments.sb.append( "null" );
				} else {
					writeJsonValue( arguments.sb, arguments.value[ k ] );
				}
			}
			arguments.sb.append( "}" );
			return;
		}

		// Inspect exact JVM runtime class so numeric strings ("10.00") ALWAYS serialize as JSON strings!
		var clsName = arguments.value.getClass().getName();
		if ( compare( clsName, "java.lang.Boolean" ) == 0 ) {
			arguments.sb.append( arguments.value ? "true" : "false" );
			return;
		}
		if ( compare( clsName, "java.lang.Integer" ) == 0
			|| compare( clsName, "java.lang.Long" ) == 0
			|| compare( clsName, "java.lang.Short" ) == 0
			|| compare( clsName, "java.lang.Byte" ) == 0
			|| compare( clsName, "java.math.BigInteger" ) == 0 ) {
			arguments.sb.append( javaCast( "string", arguments.value.toString() ) );
			return;
		}
		if ( compare( clsName, "java.lang.Double" ) == 0
			|| compare( clsName, "java.lang.Float" ) == 0
			|| compare( clsName, "java.math.BigDecimal" ) == 0 ) {
			var bd = createObject( "java", "java.math.BigDecimal" ).init( javaCast( "string", arguments.value.toString() ) );
			var stripped = bd.stripTrailingZeros();
			if ( stripped.scale() <= 0 ) {
				arguments.sb.append( stripped.toPlainString() );
			} else {
				arguments.sb.append( bd.toPlainString() );
			}
			return;
		}
		writeJsonString( arguments.sb, javaCast( "string", arguments.value ) );
	}

	private void function writeJsonString( required any sb, required string s ) {
		arguments.sb.append( '"' );
		arguments.sb.append( jsonEscapeRaw( arguments.s ) );
		arguments.sb.append( '"' );
	}

	private string function jsonEscapeRaw( required string s ) {
		var jStr = javaCast( "string", arguments.s );
		var n = jStr.length();
		var out = createObject( "java", "java.lang.StringBuilder" ).init( javaCast( "int", n ) );
		var hexDigits = "0123456789abcdef";
		for ( var i = 0; i < n; i++ ) {
			var code = charCodeAt( jStr, i );
			if ( code == 34 ) {
				out.append( '\"' );
			} else if ( code == 92 ) {
				out.append( "\\" );
			} else if ( code == 8 ) {
				out.append( "\b" );
			} else if ( code == 12 ) {
				out.append( "\f" );
			} else if ( code == 10 ) {
				out.append( "\n" );
			} else if ( code == 13 ) {
				out.append( "\r" );
			} else if ( code == 9 ) {
				out.append( "\t" );
			} else if ( code < 32 ) {
				out.append( "\u00" );
				out.append( mid( hexDigits, bitSHRN( code, 4 ) + 1, 1 ) );
				out.append( mid( hexDigits, bitAnd( code, 15 ) + 1, 1 ) );
			} else {
				out.append( jStr.substring( javaCast( "int", i ), javaCast( "int", i + 1 ) ) );
			}
		}
		return out.toString();
	}

	private struct function parseJsonObjectSafe( required string raw ) {
		var trimmed = trim( arguments.raw );
		if ( !len( trimmed ) || compare( left( trimmed, 1 ), "{" ) != 0 || compare( right( trimmed, 1 ), "}" ) != 0 ) {
			return { "ok": false };
		}
		try {
			var parsed = deserializeJSON( trimmed );
			if ( !isStruct( parsed ) ) {
				return { "ok": false };
			}
			return { "ok": true, "data": parsed };
		} catch ( any ex ) {
			return { "ok": false };
		}
	}

	private boolean function isStrictString( required any value ) {
		if ( isNull( arguments.value ) || !isSimpleValue( arguments.value ) ) {
			return false;
		}
		return compare( arguments.value.getClass().getName(), "java.lang.String" ) == 0;
	}

	private string function getStrictStringField( required struct map, required string key ) {
		if ( !structKeyExists( arguments.map, arguments.key ) || isNull( arguments.map[ arguments.key ] ) ) {
			return "";
		}
		var v = arguments.map[ arguments.key ];
		if ( !isStrictString( v ) ) {
			return "";
		}
		return javaCast( "string", v );
	}

	private struct function extractStrictInt( required any value ) {
		if ( isNull( arguments.value ) || !isSimpleValue( arguments.value ) ) {
			return { "ok": false };
		}
		var cls = arguments.value.getClass().getName();
		if ( compare( cls, "java.lang.Boolean" ) == 0 || compare( cls, "java.lang.String" ) == 0 ) {
			return { "ok": false };
		}
		if ( compare( cls, "java.lang.Integer" ) == 0 || compare( cls, "java.lang.Long" ) == 0 ) {
			return { "ok": true, "value": arguments.value.longValue() };
		}
		if ( compare( cls, "java.lang.Double" ) == 0
			|| compare( cls, "java.lang.Float" ) == 0
			|| compare( cls, "java.math.BigDecimal" ) == 0
			|| compare( cls, "java.math.BigInteger" ) == 0 ) {
			try {
				var bd = createObject( "java", "java.math.BigDecimal" ).init( javaCast( "string", arguments.value.toString() ) );
				return { "ok": true, "value": bd.longValueExact() };
			} catch ( any ex ) {
				return { "ok": false };
			}
		}
		return { "ok": false };
	}

	// =========================================================================
	// Type URI & Character Helpers
	// =========================================================================

	private boolean function isSafeTypePath( required string path ) {
		var n = len( arguments.path );
		if ( n == 0 || n > 2048 || compare( left( arguments.path, 1 ), "/" ) != 0 ) {
			return false;
		}
		if ( !isPrintableAsciiOnly( arguments.path )
			|| containsDisallowedUriDelimiter( arguments.path )
			|| find( "//", arguments.path ) > 0
			|| find( "\", arguments.path ) > 0
			|| find( "?", arguments.path ) > 0
			|| find( "##", arguments.path ) > 0
			|| hasMalformedPercentEscape( arguments.path )
			|| variables.forbiddenPathPercentPattern.matcher( javaCast( "string", arguments.path ) ).find() ) {
			return false;
		}
		if ( hasDotSegment( arguments.path ) || containsAnchoredSecretPrefix( arguments.path ) ) {
			return false;
		}
		return true;
	}

	private boolean function isSafeTypePass( required string pass, required array activeSecrets ) {
		return !containsControlChar( arguments.pass )
			&& !containsDisallowedUriDelimiter( arguments.pass )
			&& !containsAnchoredSecretPrefix( arguments.pass )
			&& compare( redactSecrets( arguments.pass, arguments.activeSecrets ), arguments.pass ) == 0;
	}

	private struct function inspectPercentMultiPass( required string s ) {
		var passes = [ arguments.s ];
		var cur = arguments.s;
		for ( var pass = 1; pass <= this.MAX_DECODE_PASSES; pass++ ) {
			if ( !hasValidPercentEscape( cur ) ) {
				return { "passes": passes, "exceeded": false };
			}
			var next = decodeValidPercentRunsOnce( cur );
			if ( compare( next, cur ) == 0 ) {
				return { "passes": passes, "exceeded": false };
			}
			arrayAppend( passes, next );
			cur = next;
		}
		var still = hasValidPercentEscape( cur ) && compare( decodeValidPercentRunsOnce( cur ), cur ) != 0;
		return { "passes": passes, "exceeded": still };
	}

	private string function decodeValidPercentRunsOnce( required string s ) {
		var jStr = javaCast( "string", arguments.s );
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
				out.append( decodeUtf8Replace( baos.toByteArray() ) );
			} else {
				out.append( jStr.substring( javaCast( "int", i ), javaCast( "int", i + 1 ) ) );
				i++;
			}
		}
		return out.toString();
	}

	private boolean function hasValidPercentEscape( required string s ) {
		var jStr = javaCast( "string", arguments.s );
		var n = jStr.length();
		for ( var i = 0; i + 2 < n; i++ ) {
			if ( isValidPercentAt( jStr, i ) ) {
				return true;
			}
		}
		return false;
	}

	private boolean function hasMalformedPercentEscape( required string s ) {
		var jStr = javaCast( "string", arguments.s );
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

	private boolean function hasDotSegment( required string path ) {
		var parts = javaCast( "string", arguments.path ).split( "/", javaCast( "int", -1 ) );
		for ( var seg in parts ) {
			if ( compare( seg, "." ) == 0 || compare( seg, ".." ) == 0 ) {
				return true;
			}
		}
		return false;
	}

	private boolean function containsDisallowedUriDelimiter( required string s ) {
		var jStr = javaCast( "string", arguments.s );
		var n = jStr.length();
		for ( var i = 0; i < n; i++ ) {
			var c = charCodeAt( jStr, i );
			// { } [ ] | ^ < > " ` '
			if ( c == 123 || c == 125 || c == 91 || c == 93 || c == 124 || c == 94
				|| c == 60 || c == 62 || c == 34 || c == 96 || c == 39 ) {
				return true;
			}
		}
		return false;
	}

	private string function matchCredentialPrefixAt( required any jStr, required numeric offset ) {
		for ( var prefix in variables.credentialPrefixes ) {
			if ( startsWithIgnoreCaseAscii( arguments.jStr, arguments.offset, prefix ) ) {
				return prefix;
			}
		}
		return "";
	}

	private boolean function startsWithExact( required any jStr, required numeric offset, required string target ) {
		var tLen = len( arguments.target );
		if ( arguments.offset < 0 || arguments.offset + tLen > arguments.jStr.length() ) {
			return false;
		}
		return arguments.jStr.regionMatches(
			javaCast( "boolean", false ),
			javaCast( "int", arguments.offset ),
			javaCast( "string", arguments.target ),
			javaCast( "int", 0 ),
			javaCast( "int", tLen )
		);
	}

	private boolean function startsWithIgnoreCaseAscii( required any jStr, required numeric offset, required string asciiTarget ) {
		var tLen = len( arguments.asciiTarget );
		if ( arguments.offset < 0 || arguments.offset + tLen > arguments.jStr.length() ) {
			return false;
		}
		var jTarget = javaCast( "string", arguments.asciiTarget );
		for ( var k = 0; k < tLen; k++ ) {
			var a = charCodeAt( arguments.jStr, arguments.offset + k );
			var b = charCodeAt( jTarget, k );
			if ( a != b ) {
				var la = ( a >= 65 && a <= 90 ) ? a + 32 : a;
				var lb = ( b >= 65 && b <= 90 ) ? b + 32 : b;
				if ( la != lb ) {
					return false;
				}
			}
		}
		return true;
	}

	private numeric function findBraceUnicodeEnd( required any jStr, required numeric braceIdx ) {
		var n = arguments.jStr.length();
		if ( arguments.braceIdx >= n || charCodeAt( arguments.jStr, arguments.braceIdx ) != 123 ) {
			return -1;
		}
		var p = arguments.braceIdx + 1;
		var digits = 0;
		while ( p < n && digits < 8 && hexDigitCode( charCodeAt( arguments.jStr, p ) ) >= 0 ) {
			p++;
			digits++;
		}
		if ( digits >= 1 && p < n && charCodeAt( arguments.jStr, p ) == 125 ) {
			return p;
		}
		return -1;
	}

	private numeric function parseHexIntSafe( required string hexStr ) {
		try {
			return variables.jInteger.parseInt( javaCast( "string", arguments.hexStr ), javaCast( "int", 16 ) );
		} catch ( any ex ) {
			return -1;
		}
	}

	private boolean function isValidPercentAt( required any jStr, required numeric idx ) {
		return arguments.idx + 2 < arguments.jStr.length()
			&& charCodeAt( arguments.jStr, arguments.idx ) == 37
			&& hexDigitCode( charCodeAt( arguments.jStr, arguments.idx + 1 ) ) >= 0
			&& hexDigitCode( charCodeAt( arguments.jStr, arguments.idx + 2 ) ) >= 0;
	}

	private boolean function isTwoHexAt( required any jStr, required numeric idx ) {
		return arguments.idx + 1 < arguments.jStr.length()
			&& hexDigitCode( charCodeAt( arguments.jStr, arguments.idx ) ) >= 0
			&& hexDigitCode( charCodeAt( arguments.jStr, arguments.idx + 1 ) ) >= 0;
	}

	private boolean function isFourHexAt( required any jStr, required numeric idx ) {
		return arguments.idx + 3 < arguments.jStr.length()
			&& hexDigitCode( charCodeAt( arguments.jStr, arguments.idx ) ) >= 0
			&& hexDigitCode( charCodeAt( arguments.jStr, arguments.idx + 1 ) ) >= 0
			&& hexDigitCode( charCodeAt( arguments.jStr, arguments.idx + 2 ) ) >= 0
			&& hexDigitCode( charCodeAt( arguments.jStr, arguments.idx + 3 ) ) >= 0;
	}

	private numeric function parseHex4( required any jStr, required numeric idx ) {
		return bitOr(
			bitOr(
				bitSHLN( hexDigitCode( charCodeAt( arguments.jStr, arguments.idx ) ), 12 ),
				bitSHLN( hexDigitCode( charCodeAt( arguments.jStr, arguments.idx + 1 ) ), 8 )
			),
			bitOr(
				bitSHLN( hexDigitCode( charCodeAt( arguments.jStr, arguments.idx + 2 ) ), 4 ),
				hexDigitCode( charCodeAt( arguments.jStr, arguments.idx + 3 ) )
			)
		);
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

	private numeric function charCodeAt( required any jStr, required numeric zeroIdx ) {
		return asc( arguments.jStr.substring( javaCast( "int", arguments.zeroIdx ), javaCast( "int", arguments.zeroIdx + 1 ) ) );
	}

	private boolean function isHighSurrogateCode( required numeric code ) {
		return arguments.code >= 55296 && arguments.code <= 56319;
	}

	private boolean function isLowSurrogateCode( required numeric code ) {
		return arguments.code >= 56320 && arguments.code <= 57343;
	}

	private boolean function isDisallowedControlCode( required numeric code ) {
		return arguments.code <= 31
			|| ( arguments.code >= 127 && arguments.code <= 159 )
			|| arguments.code == 8232
			|| arguments.code == 8233;
	}

	private boolean function isAsciiAlnumCode( required numeric c ) {
		return ( arguments.c >= 48 && arguments.c <= 57 )
			|| ( arguments.c >= 65 && arguments.c <= 90 )
			|| ( arguments.c >= 97 && arguments.c <= 122 );
	}

	private boolean function isHmacKeyCode( required numeric c ) {
		return isAsciiAlnumCode( arguments.c ) || arguments.c == 95 || arguments.c == 46 || arguments.c == 45 || arguments.c == 42;
	}

	private boolean function isHmacSigCode( required numeric c ) {
		return isAsciiAlnumCode( arguments.c )
			|| arguments.c == 43 || arguments.c == 47 || arguments.c == 61
			|| arguments.c == 95 || arguments.c == 45 || arguments.c == 46;
	}

	private boolean function isCredentialBodyCode( required numeric c ) {
		if ( arguments.c < 33 || arguments.c > 126 ) {
			return false;
		}
		// Exclude structural delimiters: " ' < > , ; ( ) [ ] { } \ ? & % :
		return arguments.c != 34 && arguments.c != 39 && arguments.c != 60 && arguments.c != 62
			&& arguments.c != 44 && arguments.c != 59 && arguments.c != 40 && arguments.c != 41
			&& arguments.c != 91 && arguments.c != 93 && arguments.c != 123 && arguments.c != 125
			&& arguments.c != 92 && arguments.c != 63 && arguments.c != 38
			&& arguments.c != 37 && arguments.c != 58;
	}

	private boolean function isAuthSchemeTokenCode( required numeric c ) {
		return isCredentialBodyCode( arguments.c ) || arguments.c == 58;
	}

	private boolean function isPureAsciiLetters( required any jStr, required numeric startIdx, required numeric endIdx ) {
		for ( var idx = arguments.startIdx; idx < arguments.endIdx; idx++ ) {
			var ch = charCodeAt( arguments.jStr, idx );
			if ( !( ( ch >= 65 && ch <= 90 ) || ( ch >= 97 && ch <= 122 ) ) ) {
				return false;
			}
		}
		return true;
	}

	private boolean function isSingleCaseProseWord( required any jStr, required numeric startIdx, required numeric endIdx ) {
		if ( arguments.endIdx <= arguments.startIdx ) {
			return false;
		}
		var first = charCodeAt( arguments.jStr, arguments.startIdx );
		if ( !( ( first >= 65 && first <= 90 ) || ( first >= 97 && first <= 122 ) ) ) {
			return false;
		}
		// Plain prose words are all-lowercase ("authentication") or Title-case ("Authentication"),
		// never mixed-case Base64/camelCase ("YWRtaW46cGFz", "mySecretToken") or ALL-CAPS tokens.
		for ( var idx = arguments.startIdx + 1; idx < arguments.endIdx; idx++ ) {
			var ch = charCodeAt( arguments.jStr, idx );
			if ( ch < 97 || ch > 122 ) {
				return false;
			}
		}
		return true;
	}

	private boolean function isTrailingPunctCode( required numeric c ) {
		return arguments.c == 46 || arguments.c == 33 || arguments.c == 63 || arguments.c == 58;
	}

	private void function appendSpans( required array dest, required array src ) {
		for ( var item in arguments.src ) {
			arrayAppend( arguments.dest, item );
		}
	}

	private any function utf8Bytes( required string s ) {
		return javaCast( "string", arguments.s ).getBytes( variables.jStandardCharsets.UTF_8 );
	}

	private string function decodeUtf8Replace( required any bytes ) {
		try {
			return variables.jStandardCharsets.UTF_8
				.newDecoder()
				.onMalformedInput( variables.jCodingErrorAction.REPLACE )
				.onUnmappableCharacter( variables.jCodingErrorAction.REPLACE )
				.decode( variables.jByteBuffer.wrap( arguments.bytes ) )
				.toString();
		} catch ( any ex ) {
			return chr( 65533 );
		}
	}

	private string function rfc3986EncodeBytes( required any bytes, required boolean uppercaseHex ) {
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

}
