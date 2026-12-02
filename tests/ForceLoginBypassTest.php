<?php

declare( strict_types=1 );

namespace RadishConcepts\TwoFactor\Tests;

use PHPUnit\Framework\TestCase;
use RadishConcepts\TwoFactor\Frontend\Controller;
use RadishConcepts\TwoFactor\Routes;

/**
 * The "Redirect to login if not logged in" plugin sends every logged-out
 * visitor to wp-login.php unless `rtl_override_redirect` returns true. The 2FA
 * pages run before the auth cookie is set, so they must be let through.
 */
final class ForceLoginBypassTest extends TestCase {

	protected function tearDown(): void {
		unset( $GLOBALS['wp'] );
	}

	public function test_register_hooks_the_override_filter(): void {
		global $rt2fa_test_actions;
		$rt2fa_test_actions = [];

		Controller::instance()->register();

		$hooks = array_column( $rt2fa_test_actions, 'hook' );
		self::assertContains( 'rtl_override_redirect', $hooks );
	}

	public function test_challenge_route_skips_the_login_redirect(): void {
		$GLOBALS['wp'] = (object) [ 'query_vars' => [ Routes::QUERY_VAR => Routes::ACTION_CHALLENGE ] ];

		self::assertTrue( Controller::instance()->bypass_force_login( false ) );
	}

	public function test_setup_route_skips_the_login_redirect(): void {
		$GLOBALS['wp'] = (object) [ 'query_vars' => [ Routes::QUERY_VAR => Routes::ACTION_SETUP ] ];

		self::assertTrue( Controller::instance()->bypass_force_login( false ) );
	}

	public function test_other_pages_keep_the_login_redirect(): void {
		$GLOBALS['wp'] = (object) [ 'query_vars' => [ 'pagename' => 'contact' ] ];

		self::assertFalse( Controller::instance()->bypass_force_login( false ) );
	}

	public function test_an_earlier_override_is_kept(): void {
		$GLOBALS['wp'] = (object) [ 'query_vars' => [] ];

		self::assertTrue( Controller::instance()->bypass_force_login( true ) );
	}
}
