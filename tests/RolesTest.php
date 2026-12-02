<?php

declare( strict_types=1 );

namespace RadishConcepts\TwoFactor\Tests;

use PHPUnit\Framework\TestCase;
use RadishConcepts\TwoFactor\Roles;
use RadishConcepts\TwoFactor\Admin\Settings;
use WP_User;

final class RolesTest extends TestCase {

	protected function setUp(): void {
		global $rt2fa_test_options, $rt2fa_test_super_admin, $rt2fa_test_multisite, $rt2fa_test_blogs, $rt2fa_test_user_meta, $rt2fa_test_roles;
		$rt2fa_test_options     = [];
		$rt2fa_test_roles       = [];
		$rt2fa_test_super_admin = false;
		$rt2fa_test_multisite   = false;
		$rt2fa_test_blogs       = [];
		$rt2fa_test_user_meta   = [];
	}

	protected function tearDown(): void {
		global $rt2fa_test_multisite, $rt2fa_test_blogs, $rt2fa_test_user_meta, $rt2fa_test_roles;
		$rt2fa_test_roles     = [];
		$rt2fa_test_multisite = false;
		$rt2fa_test_blogs     = [];
		$rt2fa_test_user_meta = [];
	}

	public function test_user_with_enforced_role_requires_2fa(): void {
		$this->set_settings( [ 'enforced_roles' => [ 'editor' ] ] );

		$user = new WP_User( 1, [ 'editor' ], 'eve' );

		self::assertTrue( Roles::instance()->user_requires_2fa( $user ) );
	}

	public function test_user_without_enforced_role_does_not_require_2fa(): void {
		$this->set_settings( [ 'enforced_roles' => [ 'editor' ] ] );

		$user = new WP_User( 1, [ 'subscriber' ], 'sam' );

		self::assertFalse( Roles::instance()->user_requires_2fa( $user ) );
	}

	public function test_empty_enforcement_means_no_users_required(): void {
		$this->set_settings( [ 'enforced_roles' => [] ] );

		$user = new WP_User( 1, [ 'administrator' ], 'admin' );

		self::assertFalse( Roles::instance()->user_requires_2fa( $user ) );
	}

	public function test_user_with_any_overlapping_role_is_required(): void {
		$this->set_settings( [ 'enforced_roles' => [ 'editor', 'shop_manager' ] ] );

		$user = new WP_User( 1, [ 'subscriber', 'shop_manager' ], 'sm' );

		self::assertTrue( Roles::instance()->user_requires_2fa( $user ) );
	}

	public function test_disable_constant_overrides_enforcement(): void {
		$this->set_settings( [ 'enforced_roles' => [ 'editor' ] ] );

		// Define the constant for the duration of this test only.
		if ( ! defined( 'RADISH_2FA_DISABLE_FOR_USER_ID' ) ) {
			define( 'RADISH_2FA_DISABLE_FOR_USER_ID', 99 );
		}

		$disabled = new WP_User( 99, [ 'editor' ], 'panic' );
		$normal   = new WP_User( 1, [ 'editor' ], 'eve' );

		self::assertFalse( Roles::instance()->user_requires_2fa( $disabled ), 'Constant must override' );
		self::assertTrue( Roles::instance()->user_requires_2fa( $normal ), 'Other users still enforced' );
	}

	public function test_multisite_enforced_role_on_other_site_requires_2fa(): void {
		$this->set_settings( [ 'enforced_roles' => [ 'administrator' ] ] );
		$this->enable_multisite();
		$this->add_site_role( 7, 1, [] );
		$this->add_site_role( 7, 2, [ 'administrator' ] );

		// Logging in on site 1, where the user has no role at all.
		$user = new WP_User( 7, [], 'cees' );

		self::assertTrue( Roles::instance()->user_requires_2fa( $user ) );
	}

	public function test_multisite_only_unenforced_roles_does_not_require_2fa(): void {
		$this->set_settings( [ 'enforced_roles' => [ 'administrator', 'shop_manager' ] ] );
		$this->enable_multisite();
		$this->add_site_role( 8, 1, [ 'customer' ] );
		$this->add_site_role( 8, 2, [ 'customer' ] );
		$this->add_site_role( 8, 3, [ 'customer' ] );

		$user = new WP_User( 8, [ 'customer' ], 'klant' );

		self::assertFalse( Roles::instance()->user_requires_2fa( $user ) );
	}

	public function test_multisite_enforced_role_on_archived_site_requires_2fa(): void {
		$this->set_settings( [ 'enforced_roles' => [ 'editor' ] ] );
		$this->enable_multisite();
		$this->add_site_role( 9, 1, [ 'subscriber' ] );
		$this->add_site_role( 9, 4, [ 'editor' ], true );

		$user = new WP_User( 9, [ 'subscriber' ], 'archief' );

		self::assertTrue( Roles::instance()->user_requires_2fa( $user ) );
	}

	public function test_multisite_ignores_revoked_capability_flags(): void {
		$this->set_settings( [ 'enforced_roles' => [ 'editor' ] ] );
		$this->enable_multisite();
		$this->add_site_role( 10, 1, [ 'subscriber' ] );
		$this->add_site_role( 10, 2, [ 'editor' => false, 'subscriber' => true ] );

		$user = new WP_User( 10, [ 'subscriber' ], 'revoked' );

		self::assertFalse( Roles::instance()->user_requires_2fa( $user ) );
	}

	public function test_multisite_current_site_role_still_counts(): void {
		$this->set_settings( [ 'enforced_roles' => [ 'editor' ] ] );
		$this->enable_multisite();

		// No network membership recorded, only the in-memory role on this site.
		$user = new WP_User( 11, [ 'editor' ], 'eve' );

		self::assertTrue( Roles::instance()->user_requires_2fa( $user ) );
	}

	public function test_available_roles_on_single_site_are_the_site_roles(): void {
		global $rt2fa_test_roles;
		$rt2fa_test_roles = [
			'administrator' => [ 'name' => 'Administrator' ],
			'editor'        => [ 'name' => 'Editor' ],
		];

		self::assertSame(
			[
				'administrator' => [ 'label' => 'Administrator', 'sites' => [] ],
				'editor'        => [ 'label' => 'Editor', 'sites' => [] ],
			],
			Roles::instance()->available_roles()
		);
	}

	public function test_available_roles_on_multisite_include_roles_of_every_site(): void {
		$this->enable_multisite();
		$this->add_site( 1, 'Main', [ 'administrator' => 'Administrator', 'editor' => 'Editor' ] );
		$this->add_site( 2, 'Blog', [ 'administrator' => 'Administrator', 'editor' => 'Editor' ] );
		$this->add_site( 3, 'Shop', [ 'administrator' => 'Administrator', 'shop_manager' => 'Shop manager' ] );

		$roles = Roles::instance()->available_roles();

		self::assertSame( [ 'administrator', 'editor', 'shop_manager' ], array_keys( $roles ) );
		self::assertSame( [ 'label' => 'Administrator', 'sites' => [] ], $roles['administrator'], 'A role on every site lists no sites' );
		self::assertSame( [ 'label' => 'Editor', 'sites' => [ 'Main', 'Blog' ] ], $roles['editor'] );
		self::assertSame( [ 'label' => 'Shop manager', 'sites' => [ 'Shop' ] ], $roles['shop_manager'] );
	}

	public function test_available_roles_take_the_label_of_the_first_site(): void {
		$this->enable_multisite();
		$this->add_site( 1, 'Main', [ 'member' => 'Member' ] );
		$this->add_site( 2, 'Club', [ 'member' => 'Club member' ] );

		self::assertSame( 'Member', Roles::instance()->available_roles()['member']['label'] );
	}

	public function test_available_roles_skip_a_site_without_a_role_list(): void {
		global $rt2fa_test_blogs;
		$this->enable_multisite();
		$this->add_site( 1, 'Main', [ 'administrator' => 'Administrator' ] );
		$rt2fa_test_blogs[2] = [ 'options' => [ 'blogname' => 'Broken', 'wp_2_user_roles' => 'garbage' ] ];

		self::assertSame(
			[ 'administrator' => [ 'label' => 'Administrator', 'sites' => [ 'Main' ] ] ],
			Roles::instance()->available_roles()
		);
	}

	public function test_multisite_role_of_one_site_can_be_enforced(): void {
		$this->set_settings( [ 'enforced_roles' => [ 'shop_manager' ] ] );
		$this->enable_multisite();
		$this->add_site_role( 12, 1, [ 'subscriber' ] );
		$this->add_site_role( 12, 3, [ 'shop_manager' ] );

		$user = new WP_User( 12, [ 'subscriber' ], 'winkel' );

		self::assertTrue( Roles::instance()->user_requires_2fa( $user ) );
	}

	private function enable_multisite(): void {
		global $rt2fa_test_multisite;
		$rt2fa_test_multisite = true;
	}

	/**
	 * Give a user roles on a network site, the way WordPress stores them.
	 *
	 * @param array<int|string,mixed> $roles Role keys, or a raw capabilities map.
	 */
	private function add_site_role( int $user_id, int $blog_id, array $roles, bool $archived = false ): void {
		global $rt2fa_test_blogs, $wpdb;

		$rt2fa_test_blogs[ $blog_id ]['members'][] = $user_id;
		$rt2fa_test_blogs[ $blog_id ]['archived']  = $archived;

		$caps = array_is_list( $roles ) ? array_fill_keys( $roles, true ) : $roles;
		update_user_meta( $user_id, $wpdb->get_blog_prefix( $blog_id ) . 'capabilities', $caps );
	}

	/**
	 * Register a network site with its own role list, stored the way
	 * WordPress does: in the `{prefix}user_roles` option of that site.
	 *
	 * @param array<string,string> $roles Role key => label.
	 */
	private function add_site( int $blog_id, string $name, array $roles ): void {
		global $rt2fa_test_blogs, $wpdb;

		$rt2fa_test_blogs[ $blog_id ]['options'] = [
			'blogname'                                        => $name,
			$wpdb->get_blog_prefix( $blog_id ) . 'user_roles' => array_map( static fn ( string $label ) => [ 'name' => $label ], $roles ),
		];
	}

	private function set_settings( array $settings ): void {
		global $rt2fa_test_options;
		$rt2fa_test_options[ Settings::OPTION_KEY ] = array_merge(
			[
				'enforced_roles'       => [],
				'enforce_super_admins' => true,
			],
			$settings
		);
	}
}
