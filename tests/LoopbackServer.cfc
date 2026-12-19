/**
 * Zero-dependency pure-CFML TCP loopback HTTP/1.1 server built on java.net.ServerSocket
 * (bound strictly to 127.0.0.1 on an ephemeral port) for offline PaymosClient integration tests.
 * Portable across CommandBox CLI, Lucee 5.3+, BoxLang 1.0+, and Adobe ColdFusion 2021+.
 */
component output="false" {

	public any function init( required struct observed ) {
		variables.observed = arguments.observed;
		variables.jServerSocket = createObject( "java", "java.net.ServerSocket" );
		variables.jInetAddress = createObject( "java", "java.net.InetAddress" );
		variables.jStdCharsets = createObject( "java", "java.nio.charset.StandardCharsets" );
		variables.jByteType = createObject( "java", "java.lang.Byte" ).TYPE;
		variables.jReflectArray = createObject( "java", "java.lang.reflect.Array" );
		variables.running = false;
		variables.port = 0;
		variables.socket = "";
		return this;
	}

	public numeric function start() {
		var addr = variables.jInetAddress.getByName( "127.0.0.1" );
		variables.socket = variables.jServerSocket.init( javaCast( "int", 0 ), javaCast( "int", 50 ), addr );
		variables.port = variables.socket.getLocalPort();
		variables.running = true;
		var threadName = "paymos_loopback_" & createUUID();
		thread action="run" name="#threadName#" {
			while ( variables.running ) {
				var clientSock = "";
				try {
					clientSock = variables.socket.accept();
					handleConnection( clientSock );
				} catch ( any ex ) {
					if ( !variables.running ) {
						break;
					}
				} finally {
					if ( isObject( clientSock ) ) {
						try {
							clientSock.close();
						} catch ( any ignore ) {
						}
					}
				}
			}
		}
		return variables.port;
	}

	public void function stop() {
		variables.running = false;
		if ( isObject( variables.socket ) ) {
			try {
				variables.socket.close();
			} catch ( any ignore ) {
			}
		}
	}

	private void function handleConnection( required any clientSock ) {
		arguments.clientSock.setSoTimeout( javaCast( "int", 5000 ) );
		var input = arguments.clientSock.getInputStream();
		var output = arguments.clientSock.getOutputStream();

		var requestLine = readAsciiLine( input );
		if ( !len( requestLine ) ) {
			return;
		}
		var parts = listToArray( requestLine, " " );
		if ( arrayLen( parts ) < 2 ) {
			return;
		}
		var method = uCase( parts[ 1 ] );
		var target = parts[ 2 ];
		var qPos = find( "?", target );
		var path = qPos > 0 ? left( target, qPos - 1 ) : target;
		var rawQuery = qPos > 0 ? right( target, len( target ) - qPos ) : "";

		var headers = {};
		var contentLength = 0;
		while ( true ) {
			var line = readAsciiLine( input );
			if ( !len( line ) ) {
				break;
			}
			var colon = find( ":", line );
			if ( colon > 1 ) {
				var hName = lCase( trim( left( line, colon - 1 ) ) );
				var hVal = trim( right( line, len( line ) - colon ) );
				headers[ hName ] = hVal;
				if ( compare( hName, "content-length" ) == 0 && isNumeric( hVal ) ) {
					contentLength = int( val( hVal ) );
				}
			}
		}

		var reqBody = "";
		if ( contentLength > 0 ) {
			var bodyBytes = readExactBytes( input, contentLength );
			reqBody = createObject( "java", "java.lang.String" ).init( bodyBytes, variables.jStdCharsets.UTF_8 );
		}

		var authHeader = structKeyExists( headers, "authorization" ) ? headers[ "authorization" ] : "";
		var tsHeader = structKeyExists( headers, "x-request-timestamp" ) ? headers[ "x-request-timestamp" ] : "";

		variables.observed[ "lastAuth" ] = authHeader;
		variables.observed[ "lastTimestamp" ] = tsHeader;
		variables.observed[ "lastQuery" ] = rawQuery;
		variables.observed[ "lastBody" ] = reqBody;

		if ( compare( path, "/v1/time" ) == 0 ) {
			variables.observed[ "timeHadAuth" ] = len( authHeader ) > 0;
			variables.observed[ "timeHadTimestamp" ] = len( tsHeader ) > 0;
			var mode = variables.observed[ "timeMode" ];
			if ( compare( mode, "redirect" ) == 0 ) {
				writeHttpResponse( output, 302, "Found", "", "text/plain", "https://evil.example.com/v1/time" );
				return;
			}
			if ( compare( mode, "oob" ) == 0 ) {
				writeHttpResponse( output, 200, "OK", '{"server_time":9999999999}' );
				return;
			}
			if ( compare( mode, "string" ) == 0 ) {
				writeHttpResponse( output, 200, "OK", '{"server_time":"1700000123"}' );
				return;
			}
			if ( compare( mode, "oversized" ) == 0 ) {
				writeHttpResponse( output, 200, "OK", '{"pad":"' & repeatString( "a", 20000 ) & '","server_time":1700000123}' );
				return;
			}
			if ( compare( mode, "slowloris" ) == 0 ) {
				var crlf = chr( 13 ) & chr( 10 );
				var partial = '{"server_ti';
				var hdrs = "HTTP/1.1 200 OK" & crlf
					& "Content-Type: application/json" & crlf
					& "Content-Length: 500" & crlf
					& "Connection: close" & crlf & crlf
					& partial;
				output.write( javaCast( "string", hdrs ).getBytes( variables.jStdCharsets.ISO_8859_1 ) );
				output.flush();
				try {
					createObject( "java", "java.lang.Thread" ).sleep( javaCast( "long", 4000 ) );
				} catch ( any ignore ) {
				}
				return;
			}
			writeHttpResponse( output, 200, "OK", '{"server_time":1700000123}' );
			return;
		}

		if ( compare( path, "/v1/invoices" ) == 0 && compare( method, "POST" ) == 0 ) {
			writeHttpResponse( output, 201, "Created", '{"invoice_id":"inv_loop_1","status":"awaiting_client","payment_url":"https://checkout.paymos.io/invoice/inv_loop_1"}' );
			return;
		}

		if ( compare( path, "/v1/invoices" ) == 0 && compare( method, "GET" ) == 0 ) {
			writeHttpResponse( output, 200, "OK", '{"items":[{"invoice_id":"inv_loop_1","status":"paid"}],"next_cursor":null}' );
			return;
		}

		if ( compare( path, "/v1/invoices/inv_loop_1" ) == 0 && compare( method, "GET" ) == 0 ) {
			writeHttpResponse( output, 200, "OK", '{"invoice_id":"inv_loop_1","status":"awaiting_client","payment_url":"https://pay.paymos.io/i/inv_loop_1"}' );
			return;
		}

		if ( compare( path, "/v1/invoices/inv_loop_1/cancel" ) == 0 && compare( method, "POST" ) == 0 ) {
			if ( find( '"reason":', reqBody ) == 0 ) {
				writeHttpResponse(
					output,
					400,
					"Bad Request",
					'{"type":"about:blank","title":"Bad Request","status":400,"detail":"reason is required.","code":"validation_failed"}',
					"application/problem+json; charset=utf-8"
				);
				return;
			}
			writeHttpResponse( output, 200, "OK", '{"invoice_id":"inv_loop_1","status":"cancelled","payment_url":"https://checkout.paymos.io/invoice/inv_loop_1"}' );
			return;
		}

		if ( compare( path, "/v1/invoices/inv_evil_url" ) == 0 ) {
			writeHttpResponse( output, 200, "OK", '{"invoice_id":"inv_evil_url","status":"awaiting_client","payment_url":"https://evil.example.com/invoice/inv_evil_url"}' );
			return;
		}

		if ( compare( path, "/v1/invoices/inv_leak_secret" ) == 0 ) {
			writeHttpResponse(
				output,
				400,
				"Bad Request",
				'{"type":"about:blank","title":"Bad Request","status":400,"detail":"Echoed sk_test_loopbacksecret1 and pk_test_loopback1","code":"validation_failed"}',
				"application/problem+json; charset=utf-8"
			);
			return;
		}

		if ( compare( path, "/v1/payment-channels" ) == 0 && compare( method, "POST" ) == 0 ) {
			writeHttpResponse( output, 201, "Created", '{"id":"pch_loop_1","project_id":"prj_1","external_id":"cust-1"}' );
			return;
		}

		if ( compare( path, "/v1/refunds" ) == 0 && compare( method, "POST" ) == 0 ) {
			writeHttpResponse( output, 201, "Created", '{"withdrawal_id":"wdr_ref_1","invoice_id":"inv_loop_1","mode":"full","status":"created"}' );
			return;
		}

		if ( compare( path, "/v1/balances" ) == 0 && compare( method, "GET" ) == 0 ) {
			writeHttpResponse( output, 200, "OK", '[{"currency":"USDT","available":"100.00","pending":"0.00"}]' );
			return;
		}

		if ( compare( path, "/v1/withdrawals" ) == 0 && compare( method, "POST" ) == 0 ) {
			var wdrParsed = deserializeJSON( reqBody );
			var wdrAmt = structKeyExists( wdrParsed, "amount" ) ? wdrParsed[ "amount" ] : "10.50";
			writeHttpResponse( output, 201, "Created", '{"withdrawal_id":"wdr_loop_1","status":"created","currency":"USDT","network":"TON","amount":"' & wdrAmt & '"}' );
			return;
		}

		writeHttpResponse( output, 404, "Not Found", '{"type":"about:blank","title":"Not Found","status":404,"detail":"Not found.","code":"not_found"}', "application/problem+json; charset=utf-8" );
	}

	private string function readAsciiLine( required any input ) {
		var baos = createObject( "java", "java.io.ByteArrayOutputStream" ).init();
		while ( true ) {
			var b = arguments.input.read();
			if ( b == -1 || b == 10 ) {
				break;
			}
			if ( b != 13 ) {
				baos.write( javaCast( "int", b ) );
			}
		}
		return createObject( "java", "java.lang.String" ).init( baos.toByteArray(), variables.jStdCharsets.ISO_8859_1 );
	}

	private any function readExactBytes( required any input, required numeric length ) {
		var buf = variables.jReflectArray.newInstance( variables.jByteType, javaCast( "int", arguments.length ) );
		var offset = 0;
		while ( offset < arguments.length ) {
			var r = arguments.input.read( buf, javaCast( "int", offset ), javaCast( "int", arguments.length - offset ) );
			if ( r == -1 ) {
				break;
			}
			offset += r;
		}
		return buf;
	}

	private void function writeHttpResponse(
		required any output,
		required numeric status,
		required string reason,
		required string body,
		string contentType = "application/json",
		string location = ""
	) {
		var crlf = chr( 13 ) & chr( 10 );
		var bodyBytes = javaCast( "string", arguments.body ).getBytes( variables.jStdCharsets.UTF_8 );
		var headerText = "HTTP/1.1 " & arguments.status & " " & arguments.reason & crlf
			& "Content-Type: " & arguments.contentType & crlf
			& "Content-Length: " & arrayLen( bodyBytes ) & crlf
			& "Connection: close" & crlf;
		if ( len( arguments.location ) ) {
			headerText &= "Location: " & arguments.location & crlf;
		}
		headerText &= crlf;
		arguments.output.write( javaCast( "string", headerText ).getBytes( variables.jStdCharsets.ISO_8859_1 ) );
		if ( arrayLen( bodyBytes ) > 0 ) {
			arguments.output.write( bodyBytes );
		}
		arguments.output.flush();
	}

}
