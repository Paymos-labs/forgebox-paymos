/**
 * Minimal mock ColdBox WireBox binder used strictly by tests/run_tests.cfm
 * to verify ModuleConfig.onLoad() registers all @paymos singletons cleanly.
 */
component output="false" {

	public any function init() {
		variables.mappings = structNew( "ordered" );
		variables.currentAlias = "";
		return this;
	}

	public any function map( required string alias ) {
		variables.currentAlias = arguments.alias;
		variables.mappings[ arguments.alias ] = {
			"to"        : "",
			"singleton" : false,
			"initArgs"  : structNew( "ordered" )
		};
		return this;
	}

	public any function to( required string path ) {
		variables.mappings[ variables.currentAlias ][ "to" ] = arguments.path;
		return this;
	}

	public any function initArg( required string name, required any value ) {
		variables.mappings[ variables.currentAlias ][ "initArgs" ][ arguments.name ] = arguments.value;
		return this;
	}

	public any function asSingleton() {
		variables.mappings[ variables.currentAlias ][ "singleton" ] = true;
		return this;
	}

	public struct function getMappings() {
		return variables.mappings;
	}

}
