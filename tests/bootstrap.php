<?php

declare( strict_types=1 );

/**
 * Lightweight WP-function stubs so we can unit-test the pure-logic classes
 * without spinning up the full WordPress test framework. Only the functions
 * actually called by the classes under test are stubbed.
 */

require_once __DIR__ . '/../vendor/autoload.php';

if ( ! defined( 'AUTH_KEY' ) ) {
	define( 'AUTH_KEY', str_repeat( 'A', 64 ) );
}
if ( ! defined( 'SECURE_AUTH_KEY' ) ) {
	define( 'SECURE_AUTH_KEY', str_repeat( 'B', 64 ) );
}
if ( ! defined( 'MINUTE_IN_SECONDS' ) ) {
	define( 'MINUTE_IN_SECONDS', 60 );
}
if ( ! defined( 'HOUR_IN_SECONDS' ) ) {
	define( 'HOUR_IN_SECONDS', 60 * MINUTE_IN_SECONDS );
}
if ( ! defined( 'DAY_IN_SECONDS' ) ) {
	define( 'DAY_IN_SECONDS', 24 * HOUR_IN_SECONDS );
}

// Security logging (failed attempts) must not clutter the test output.
ini_set( 'error_log', '/dev/null' );
if ( ! defined( 'RADISH_2FA_DIR' ) ) {
	define( 'RADISH_2FA_DIR', dirname( __DIR__ ) . '/' );
}
if ( ! defined( 'RADISH_2FA_VERSION' ) ) {
	define( 'RADISH_2FA_VERSION', '0.1.0-test' );
}

/**
 * In-memory site_transient store used by Nonce tests.
 *
 * @var array<string,mixed>
 */
global $rt2fa_test_transients, $rt2fa_test_transient_ttls, $rt2fa_test_options, $rt2fa_test_user_meta, $rt2fa_test_super_admin, $rt2fa_test_actions, $rt2fa_test_mails, $rt2fa_test_multisite, $rt2fa_test_blogs, $rt2fa_test_roles;
$rt2fa_test_transients     = [];
$rt2fa_test_transient_ttls = [];
$rt2fa_test_options      = [];
$rt2fa_test_user_meta    = [];
$rt2fa_test_super_admin  = false;
$rt2fa_test_actions      = [];
$rt2fa_test_mails        = [];
$rt2fa_test_multisite    = false;
$rt2fa_test_blogs        = [];
$rt2fa_test_roles        = [];

if ( ! function_exists( 'add_action' ) ) {
	function add_action( string $hook, $callback, int $priority = 10, int $accepted_args = 1 ): bool {
		global $rt2fa_test_actions;
		$rt2fa_test_actions[] = [
			'hook'     => $hook,
			'callback' => $callback,
			'priority' => $priority,
		];

		return true;
	}
}

if ( ! function_exists( 'add_filter' ) ) {
	function add_filter( string $hook, $callback, int $priority = 10, int $accepted_args = 1 ): bool {
		return add_action( $hook, $callback, $priority, $accepted_args );
	}
}

if ( ! function_exists( 'do_action' ) ) {
	function do_action( string $hook, ...$args ): void {
		global $rt2fa_test_actions;
		foreach ( $rt2fa_test_actions as $action ) {
			if ( $action['hook'] === $hook ) {
				call_user_func_array( $action['callback'], $args );
			}
		}
	}
}

if ( ! class_exists( 'WP_Error' ) ) {
	class WP_Error {
		public function __construct( public string $code = '', public string $message = '', public $data = '' ) {}

		public function get_error_code(): string {
			return $this->code;
		}
	}
}

if ( ! function_exists( 'set_site_transient' ) ) {
	function set_site_transient( string $key, $value, int $ttl = 0 ): bool {
		global $rt2fa_test_transients, $rt2fa_test_transient_ttls;
		$rt2fa_test_transients[ $key ]     = $value;
		$rt2fa_test_transient_ttls[ $key ] = $ttl;

		return true;
	}
}

if ( ! function_exists( 'get_site_transient' ) ) {
	function get_site_transient( string $key ) {
		global $rt2fa_test_transients;

		return $rt2fa_test_transients[ $key ] ?? false;
	}
}

if ( ! function_exists( 'delete_site_transient' ) ) {
	function delete_site_transient( string $key ): bool {
		global $rt2fa_test_transients;
		unset( $rt2fa_test_transients[ $key ] );

		return true;
	}
}

if ( ! function_exists( 'is_multisite' ) ) {
	function is_multisite(): bool {
		global $rt2fa_test_multisite;

		return (bool) $rt2fa_test_multisite;
	}
}

/**
 * Network sites used by the multisite Roles tests, keyed by blog ID.
 * Each entry: [ 'members' => int[], 'archived' => bool ].
 */
if ( ! function_exists( 'get_blogs_of_user' ) ) {
	function get_blogs_of_user( int $user_id, bool $all = false ): array {
		global $rt2fa_test_blogs;

		$blogs = [];
		foreach ( $rt2fa_test_blogs as $blog_id => $blog ) {
			if ( ! in_array( $user_id, $blog['members'] ?? [], true ) ) {
				continue;
			}
			if ( ! $all && ! empty( $blog['archived'] ) ) {
				continue;
			}
			$blogs[ $blog_id ] = (object) [ 'userblog_id' => $blog_id ];
		}

		return $blogs;
	}
}

/**
 * Sites of the network, in blog ID order. Entries may carry an 'options'
 * map, read by get_blog_option().
 */
if ( ! function_exists( 'get_sites' ) ) {
	function get_sites( array $args = [] ): array {
		global $rt2fa_test_blogs;

		$ids = array_keys( $rt2fa_test_blogs );
		sort( $ids );

		if ( 'ids' === ( $args['fields'] ?? '' ) ) {
			return $ids;
		}

		return array_map( static fn ( int $id ) => (object) [ 'blog_id' => (string) $id ], $ids );
	}
}

if ( ! function_exists( 'get_blog_option' ) ) {
	function get_blog_option( int $blog_id, string $key, $default = false ) {
		global $rt2fa_test_blogs;

		return $rt2fa_test_blogs[ $blog_id ]['options'][ $key ] ?? $default;
	}
}

if ( ! function_exists( 'translate_user_role' ) ) {
	function translate_user_role( string $name, string $domain = 'default' ): string {
		return $name;
	}
}

if ( ! class_exists( 'WP_Roles' ) ) {
	class WP_Roles {
		/** @var array<string,array{name:string}> */
		public array $roles = [];
	}
}

if ( ! function_exists( 'wp_roles' ) ) {
	function wp_roles(): WP_Roles {
		global $rt2fa_test_roles;

		$roles        = new WP_Roles();
		$roles->roles = (array) $rt2fa_test_roles;

		return $roles;
	}
}

if ( ! defined( 'OBJECT' ) ) {
	define( 'OBJECT', 'OBJECT' );
}
if ( ! defined( 'ARRAY_A' ) ) {
	define( 'ARRAY_A', 'ARRAY_A' );
}
if ( ! function_exists( 'wp_json_encode' ) ) {
	function wp_json_encode( $value, int $flags = 0 ) {
		return json_encode( $value, $flags );
	}
}

if ( ! class_exists( 'wpdb' ) ) {
	class wpdb {
		public string $base_prefix = 'wp_';

		public function get_blog_prefix( $blog_id = null ): string {
			$blog_id = (int) $blog_id;

			return $blog_id <= 1 ? $this->base_prefix : $this->base_prefix . $blog_id . '_';
		}

		/** @var string[] Queries seen by get_var(), for the AttemptLimit lock tests. */
		public array $queries = [];

		/** What GET_LOCK() answers: '1' acquired, '0' timed out, null unsupported. */
		public ?string $lock_result = '1';

		public function prepare( string $query, ...$args ): string {
			return vsprintf( str_replace( [ '%s', '%d' ], [ "'%s'", '%d' ], $query ), $args );
		}

		public function get_var( string $query ) {
			$this->queries[] = $query;

			return str_starts_with( $query, 'SELECT GET_LOCK' ) ? $this->lock_result : '1';
		}

		public string $usermeta = 'wp_usermeta';

		public function esc_like( string $text ): string {
			return addcslashes( $text, '_%\\' );
		}

		/**
		 * Answers the one usermeta lookup Nonce makes: the row holding a meta key.
		 */
		public function get_row( string $query, $output = OBJECT ) {
			global $rt2fa_test_user_meta;

			if ( ! preg_match( "/meta_key = '([^']+)'/", $query, $match ) ) {
				return null;
			}

			foreach ( $rt2fa_test_user_meta as $user_id => $meta ) {
				if ( array_key_exists( $match[1], $meta ) ) {
					return [ 'user_id' => (string) $user_id, 'meta_value' => $meta[ $match[1] ] ];
				}
			}

			return null;
		}

		/**
		 * Answers Nonce's purge query: one user's meta rows whose key starts with
		 * one of the LIKE prefixes in the query.
		 */
		public function get_results( string $query, $output = OBJECT ): array {
			global $rt2fa_test_user_meta;

			if ( ! preg_match( '/user_id = (\d+)/', $query, $user ) ) {
				return [];
			}
			preg_match_all( "/LIKE '([^']+)%'/", $query, $likes );
			$prefixes = array_map( 'stripslashes', $likes[1] );

			$rows = [];
			foreach ( $rt2fa_test_user_meta[ (int) $user[1] ] ?? [] as $key => $value ) {
				foreach ( $prefixes as $prefix ) {
					if ( str_starts_with( (string) $key, $prefix ) ) {
						$rows[] = [ 'meta_key' => (string) $key, 'meta_value' => $value ];
						break;
					}
				}
			}

			return $rows;
		}
	}
}

global $wpdb;
$wpdb = new wpdb();

/**
 * In-memory session store for SessionGuard tests: [ user_id => [ token => session ] ].
 * $rt2fa_test_session_token is what wp_get_session_token() returns.
 */
global $rt2fa_test_sessions, $rt2fa_test_session_token;
$rt2fa_test_sessions      = [];
$rt2fa_test_session_token = '';

if ( ! class_exists( 'WP_Session_Tokens' ) ) {
	class WP_Session_Tokens {
		private function __construct( private int $user_id ) {}

		public static function get_instance( int $user_id ): self {
			return new self( $user_id );
		}

		public function get( string $token ): ?array {
			global $rt2fa_test_sessions;

			return $rt2fa_test_sessions[ $this->user_id ][ $token ] ?? null;
		}

		public function destroy( string $token ): void {
			global $rt2fa_test_sessions;
			unset( $rt2fa_test_sessions[ $this->user_id ][ $token ] );
		}
	}
}

if ( ! function_exists( 'wp_get_session_token' ) ) {
	function wp_get_session_token(): string {
		global $rt2fa_test_session_token;

		return (string) $rt2fa_test_session_token;
	}
}

if ( ! function_exists( 'get_option' ) ) {
	function get_option( string $key, $default = false ) {
		global $rt2fa_test_options;

		return $rt2fa_test_options[ $key ] ?? $default;
	}
}

if ( ! function_exists( 'get_site_option' ) ) {
	function get_site_option( string $key, $default = false ) {
		return get_option( $key, $default );
	}
}

if ( ! function_exists( 'update_option' ) ) {
	function update_option( string $key, $value, bool $autoload = true ): bool {
		global $rt2fa_test_options;
		$rt2fa_test_options[ $key ] = $value;

		return true;
	}
}

if ( ! function_exists( 'wp_parse_args' ) ) {
	function wp_parse_args( $args, array $defaults = [] ): array {
		if ( ! is_array( $args ) ) {
			$args = [];
		}

		return array_merge( $defaults, $args );
	}
}

if ( ! function_exists( 'is_super_admin' ) ) {
	function is_super_admin( $user_id = false ): bool {
		global $rt2fa_test_super_admin;

		return (bool) $rt2fa_test_super_admin;
	}
}

if ( ! function_exists( 'apply_filters' ) ) {
	function apply_filters( string $hook, $value ) {
		return $value;
	}
}

if ( ! function_exists( 'get_bloginfo' ) ) {
	function get_bloginfo( string $key = '' ): string {
		return 'Test Site';
	}
}

if ( ! function_exists( 'home_url' ) ) {
	function home_url( string $path = '' ): string {
		return 'https://example.test' . $path;
	}
}

if ( ! function_exists( 'wp_parse_url' ) ) {
	function wp_parse_url( string $url, int $component = -1 ) {
		return parse_url( $url, $component );
	}
}

if ( ! function_exists( 'admin_url' ) ) {
	function admin_url( string $path = '' ): string {
		return 'https://example.test/wp-admin/' . ltrim( $path, '/' );
	}
}

if ( ! function_exists( 'wp_unslash' ) ) {
	function wp_unslash( $value ) {
		return is_string( $value ) ? stripslashes( $value ) : $value;
	}
}

if ( ! function_exists( 'wp_validate_redirect' ) ) {
	/**
	 * Faithful reproduction of WordPress core's wp_validate_redirect() for the
	 * behaviours RedirectTarget relies on — crucially the quirk that an empty
	 * (host-less) location is returned unchanged rather than replaced by the
	 * fallback. Allowed host is derived from home_url().
	 */
	function wp_validate_redirect( string $location, string $default = '' ): string {
		$location = trim( $location, " \t\n\r\0\x08\x0B" );

		if ( str_starts_with( $location, '//' ) ) {
			$location = 'http:' . $location;
		}

		$cut  = strpos( $location, '?' );
		$test = false !== $cut ? substr( $location, 0, $cut ) : $location;
		$lp   = parse_url( $test );

		if ( false === $lp ) {
			return $default;
		}

		if ( isset( $lp['scheme'] ) && ! isset( $lp['host'] ) ) {
			return $default;
		}

		// Host-less (relative or empty) locations are returned as-is by core.
		if ( ! isset( $lp['host'] ) ) {
			return $location;
		}

		$home_host = (string) parse_url( home_url(), PHP_URL_HOST );
		if ( strtolower( $lp['host'] ) !== strtolower( $home_host ) ) {
			return $default;
		}

		return $location;
	}
}

if ( ! function_exists( 'add_query_arg' ) ) {
	function add_query_arg( $key, $value = null, $url = '' ): string {
		if ( is_array( $key ) ) {
			$args = $key;
			$url  = $value ?? '';
		} else {
			$args = [ $key => $value ];
		}

		$separator = str_contains( $url, '?' ) ? '&' : '?';
		$query     = http_build_query( $args );

		return $url . $separator . $query;
	}
}

if ( ! function_exists( 'wp_generate_password' ) ) {
	function wp_generate_password( int $length = 12, bool $special_chars = true, bool $extra_special = false ): string {
		$chars = '0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ';
		$out   = '';
		for ( $i = 0; $i < $length; $i++ ) {
			$out .= $chars[ random_int( 0, strlen( $chars ) - 1 ) ];
		}

		return $out;
	}
}

if ( ! function_exists( 'wp_hash_password' ) ) {
	function wp_hash_password( string $password ): string {
		return password_hash( $password, PASSWORD_BCRYPT, [ 'cost' => 4 ] );
	}
}

if ( ! function_exists( 'wp_check_password' ) ) {
	function wp_check_password( string $password, string $hash ): bool {
		return password_verify( $password, $hash );
	}
}

// User-meta + WP_User stubs for Roles tests.
if ( ! class_exists( 'WP_User' ) ) {
	class WP_User {
		public int $ID;
		public array $roles;
		public string $user_login;
		public string $user_email = '';

		public function __construct( int $id, array $roles = [], string $login = '', string $email = '' ) {
			$this->ID         = $id;
			$this->roles      = $roles;
			$this->user_login = $login;
			$this->user_email = $email;
		}
	}
}

if ( ! function_exists( 'get_user_meta' ) ) {
	function get_user_meta( int $user_id, string $key, bool $single = false ) {
		global $rt2fa_test_user_meta;
		$value = $rt2fa_test_user_meta[ $user_id ][ $key ] ?? '';

		return $single ? $value : ( '' === $value ? [] : [ $value ] );
	}
}

if ( ! function_exists( 'update_user_meta' ) ) {
	function update_user_meta( int $user_id, string $key, $value ): bool {
		global $rt2fa_test_user_meta;
		$rt2fa_test_user_meta[ $user_id ][ $key ] = $value;

		return true;
	}
}

if ( ! function_exists( 'delete_user_meta' ) ) {
	function delete_user_meta( int $user_id, string $key ): bool {
		global $rt2fa_test_user_meta;
		unset( $rt2fa_test_user_meta[ $user_id ][ $key ] );

		return true;
	}
}

if ( ! function_exists( 'is_email' ) ) {
	function is_email( string $email ) {
		return false === filter_var( $email, FILTER_VALIDATE_EMAIL ) ? false : $email;
	}
}

if ( ! function_exists( 'wp_mail' ) ) {
	function wp_mail( $to, string $subject, string $message, $headers = '', $attachments = [] ): bool {
		global $rt2fa_test_mails;
		$rt2fa_test_mails[] = [
			'to'      => $to,
			'subject' => $subject,
			'message' => $message,
		];

		return true;
	}
}

if ( ! function_exists( 'get_network' ) ) {
	function get_network() {
		global $rt2fa_test_network;

		return $rt2fa_test_network ?? null;
	}
}

if ( ! function_exists( '__' ) ) {
	function __( string $text, string $domain = 'default' ): string {
		return $text;
	}
}

if ( ! function_exists( 'esc_html__' ) ) {
	function esc_html__( string $text, string $domain = 'default' ): string {
		return $text;
	}
}

if ( ! function_exists( '_n' ) ) {
	function _n( string $single, string $plural, int $number, string $domain = 'default' ): string {
		return 1 === $number ? $single : $plural;
	}
}
