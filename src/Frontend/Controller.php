<?php

declare( strict_types=1 );

namespace RadishConcepts\TwoFactor\Frontend;

use RadishConcepts\TwoFactor\Activation;
use RadishConcepts\TwoFactor\Admin\Settings;
use RadishConcepts\TwoFactor\Auth\Nonce;
use RadishConcepts\TwoFactor\Auth\RedirectTarget;
use RadishConcepts\TwoFactor\Auth\SessionGuard;
use RadishConcepts\TwoFactor\Methods\Method;
use RadishConcepts\TwoFactor\Routes;
use RadishConcepts\TwoFactor\Security\AttemptLimit;
use RadishConcepts\TwoFactor\Security\BackupCodes;
use RadishConcepts\TwoFactor\Security\EmailMailer;
use RadishConcepts\TwoFactor\Security\EmailOtp;
use RadishConcepts\TwoFactor\Security\EmailRateLimit;
use RadishConcepts\TwoFactor\Security\Qr;
use RadishConcepts\TwoFactor\Security\Totp;
use RadishConcepts\TwoFactor\Storage\UserMeta;
use WP_User;

final class Controller {

	/** Outcomes of a code check under the attempt limit. */
	private const CODE_OK     = 'ok';
	private const CODE_WRONG  = 'wrong';
	private const CODE_LOCKED = 'locked';

	private static ?self $instance = null;

	public static function instance(): self {
		return self::$instance ??= new self();
	}

	public function register(): void {
		add_action( 'init', [ $this, 'register_rewrites' ] );
		add_action( 'init', [ $this, 'maybe_flush_rewrites' ], 99 );
		add_filter( 'query_vars', [ $this, 'register_query_vars' ] );
		add_action( 'template_redirect', [ $this, 'route' ] );
		add_filter( 'rtl_override_redirect', [ $this, 'bypass_force_login' ] );
	}

	/**
	 * Let the "Redirect to login if not logged in" plugin skip the 2FA routes.
	 *
	 * The setup and challenge pages run before the auth cookie is set. That
	 * plugin sends every logged-out visitor to wp-login.php, so the user went
	 * back to the password form and never saw the 2FA step. route() ends every
	 * request to these routes, so no site content reaches a logged-out visitor.
	 *
	 * @param mixed $override True when another callback already skips the redirect.
	 */
	public function bypass_force_login( $override ): bool {
		return true === $override || Routes::is_current_request();
	}

	public function register_rewrites(): void {
		add_rewrite_rule(
			'^2fa/(setup|challenge)/?$',
			'index.php?' . Routes::QUERY_VAR . '=$matches[1]',
			'top'
		);
	}

	public function maybe_flush_rewrites(): void {
		if ( get_option( Activation::REWRITE_VERSION_KEY ) === RADISH_2FA_VERSION ) {
			return;
		}

		flush_rewrite_rules( false );
		update_option( Activation::REWRITE_VERSION_KEY, RADISH_2FA_VERSION, false );
	}

	public function register_query_vars( array $vars ): array {
		$vars[] = Routes::QUERY_VAR;

		return $vars;
	}

	public function route(): void {
		$action = (string) get_query_var( Routes::QUERY_VAR );
		if ( '' === $action ) {
			return;
		}

		nocache_headers();

		$token   = isset( $_GET[ Routes::TOKEN_PARAM ] ) ? sanitize_text_field( wp_unslash( $_GET[ Routes::TOKEN_PARAM ] ) ) : '';
		$payload = Nonce::instance()->peek( $token );

		if ( null === $payload ) {
			$this->handle_stale_token( $token, $action );
			exit;
		}

		$user = get_userdata( (int) $payload['user_id'] );
		if ( ! $user instanceof WP_User ) {
			$this->render_expired();
			exit;
		}

		// A token only opens the route of its own step. Send it there instead of
		// serving it, so a challenge token can never reach setup.
		$expected_action = Routes::action_for_mode( (string) $payload['mode'] );
		if ( '' === $expected_action ) {
			$this->render_expired();
			exit;
		}

		if ( $expected_action !== $action ) {
			wp_safe_redirect( Routes::url_for_action( $expected_action, $token ) );
			exit;
		}

		// Setup replaces the user's secret and backup codes, so it is only for
		// users who have no 2FA yet. A setup token of a user who has enrolled
		// since it was issued is spent.
		if ( Nonce::MODE_SETUP === $payload['mode'] && UserMeta::instance()->is_enrolled( $user->ID ) ) {
			Nonce::instance()->consume( $token );
			$this->render_expired();
			exit;
		}

		$is_post = 'POST' === ( $_SERVER['REQUEST_METHOD'] ?? 'GET' );

		// Too many wrong codes for this user recently: don't even show the form.
		// POSTs are checked inside verify_with_limit() instead, under the lock:
		// reading the counter here would cache it for the rest of the request.
		if ( ! $is_post && AttemptLimit::instance()->is_locked( $user->ID ) ) {
			Nonce::instance()->consume( $token );
			$this->render_locked();
			exit;
		}

		// The visitor is demonstrably still working through the flow: restart the
		// idle window so a slow (but real) attempt doesn't expire under them.
		Nonce::instance()->touch( $token );

		switch ( $action ) {
			case Routes::ACTION_SETUP:
				$is_post ? $this->handle_setup_post( $token, $payload, $user ) : $this->render_setup( $token, $payload, $user );
				break;

			case Routes::ACTION_CHALLENGE:
				$is_post ? $this->handle_challenge_post( $token, $payload, $user ) : $this->render_challenge( $token, $payload, $user );
				break;

			default:
				$this->render_expired();
		}

		exit;
	}

	// ──────────────────────────────────────────────────────────────────────
	//  SETUP
	// ──────────────────────────────────────────────────────────────────────

	private function render_setup( string $token, array $payload, WP_User $user, ?string $error = null, ?string $info = null ): void {
		if ( Nonce::MODE_BACKUP === ( $payload['mode'] ?? '' ) ) {
			$this->render_backup_codes( $token, $payload );

			return;
		}

		if ( ! empty( $_GET['reset_method'] ) ) {
			$payload = $this->clear_chosen_method( $token, $payload );
		}

		$enabled_methods = Settings::instance()->enabled_methods();
		$chosen          = $this->normalize_chosen_method( $payload['chosen_method'] ?? null, $enabled_methods );

		if ( null === $chosen ) {
			if ( count( $enabled_methods ) === 1 ) {
				// Only one method available: skip the chooser and resolve it on the fly.
				$payload = $this->set_chosen_method( $token, $payload, $enabled_methods[0] );
				$chosen  = $enabled_methods[0];
			} else {
				$this->render_setup_chooser( $token, $payload, $user, $enabled_methods, $error );

				return;
			}
		}

		if ( Method::EMAIL === $chosen ) {
			$payload = $this->ensure_email_code( $token, $payload, $user );
			$this->render_setup_email( $token, $payload, $user, $error, $info );

			return;
		}

		$this->render_setup_totp( $token, $payload, $user, $error );
	}

	private function render_setup_chooser( string $token, array $payload, WP_User $user, array $methods, ?string $error ): void {
		$this->render_template( 'setup-method-chooser.php', [
			'token'   => $token,
			'user'    => $user,
			'methods' => $methods,
			'error'   => $error,
		] );
	}

	private function render_setup_totp( string $token, array $payload, WP_User $user, ?string $error ): void {
		$info   = null;
		$secret = (string) ( $payload['pending_secret'] ?? '' );
		if ( '' === $secret ) {
			// Lazy-generate a TOTP secret only once the user has committed to TOTP.
			$secret  = Totp::instance()->generate_secret();
			$payload = array_merge( $payload, [ 'pending_secret' => $secret ] );
			Nonce::instance()->update( $token, $payload );

			// The new QR code looks exactly like the one of the setup that expired,
			// so without a word the user keeps typing codes from the old entry.
			if ( UserMeta::instance()->take_setup_restarted( $user->ID ) ) {
				$info = __( 'Your previous setup session expired, so this is a new QR code. If you already added this account to your authenticator app, delete that entry and scan this code.', 'radish-2fa' );
			}
		}

		$qr_uri = Totp::instance()->get_qr_provisioning_uri( $user, $secret );

		$this->render_template( 'setup.php', [
			'token'  => $token,
			'user'   => $user,
			'secret' => $secret,
			'qr_svg' => Qr::svg( $qr_uri ),
			'error'  => $error,
			'info'   => $info,
		] );
	}

	private function render_setup_email( string $token, array $payload, WP_User $user, ?string $error, ?string $info ): void {
		$enabled_methods = Settings::instance()->enabled_methods();

		if ( null === $info && UserMeta::instance()->take_setup_restarted( $user->ID ) ) {
			$info = __( 'Your previous setup session expired. Only the code in the newest email works; codes from earlier emails no longer do.', 'radish-2fa' );
		}

		$this->render_template( 'setup-email.php', [
			'token'            => $token,
			'user'             => $user,
			'masked_email'     => $this->mask_email( (string) $user->user_email ),
			'error'            => $error,
			'info'             => $info,
			'cooldown_seconds' => EmailRateLimit::instance()->seconds_until_next_send( $user->ID ),
			'can_choose_again' => count( $enabled_methods ) > 1,
			'chooser_url'      => add_query_arg(
				[ Routes::TOKEN_PARAM => $token, 'reset_method' => '1' ],
				home_url( '/' . Routes::setup_path() )
			),
		] );
	}

	private function handle_setup_post( string $token, array $payload, WP_User $user ): void {
		if ( Nonce::MODE_BACKUP === ( $payload['mode'] ?? '' ) ) {
			$this->complete_login( $token, $payload, $user );

			return;
		}

		$enabled_methods = Settings::instance()->enabled_methods();
		$chosen          = $this->normalize_chosen_method( $payload['chosen_method'] ?? null, $enabled_methods );

		// Chooser POST: validate the picked method, store it, redraw the setup screen.
		if ( null === $chosen ) {
			$picked = isset( $_POST['method'] ) ? sanitize_key( wp_unslash( $_POST['method'] ) ) : '';
			if ( ! Method::is_valid( $picked ) || ! in_array( $picked, $enabled_methods, true ) ) {
				$this->render_setup_chooser( $token, $payload, $user, $enabled_methods, __( 'Please choose a verification method.', 'radish-2fa' ) );

				return;
			}
			$payload = $this->set_chosen_method( $token, $payload, $picked );
			$this->render_setup( $token, $payload, $user );

			return;
		}

		if ( Method::EMAIL === $chosen ) {
			$this->handle_setup_email_post( $token, $payload, $user );

			return;
		}

		$this->handle_setup_totp_post( $token, $payload, $user );
	}

	private function handle_setup_totp_post( string $token, array $payload, WP_User $user ): void {
		$secret = (string) ( $payload['pending_secret'] ?? '' );
		$code   = isset( $_POST['code'] ) ? sanitize_text_field( wp_unslash( $_POST['code'] ) ) : '';

		$outcome = $this->verify_with_limit(
			$token,
			$user,
			$code,
			static fn (): bool => '' !== $secret && Totp::instance()->verify( $secret, $code )
		);

		if ( self::CODE_LOCKED === $outcome ) {
			return;
		}

		if ( self::CODE_WRONG === $outcome ) {
			$this->render_setup_totp( $token, $payload, $user, __( 'The code is incorrect. Please try again.', 'radish-2fa' ) );

			return;
		}

		$plain_codes = BackupCodes::instance()->generate();

		UserMeta::instance()->set_secret( $user->ID, $secret );
		UserMeta::instance()->set_backup_code_hashes( $user->ID, BackupCodes::instance()->hash_all( $plain_codes ) );

		$this->advance_to_backup_codes( $token, $payload, $user, $plain_codes );
	}

	private function handle_setup_email_post( string $token, array $payload, WP_User $user ): void {
		$action = isset( $_POST['r2fa_action'] ) ? sanitize_key( wp_unslash( $_POST['r2fa_action'] ) ) : 'verify';

		if ( 'resend' === $action ) {
			$payload = $this->resend_email_code( $token, $payload, $user );
			$info    = ! empty( $payload['email_code_hash'] )
				? __( 'A new code has been sent.', 'radish-2fa' )
				: null;
			$error   = empty( $payload['email_code_hash'] )
				? __( 'You have requested too many codes. Please wait a bit and try again.', 'radish-2fa' )
				: null;

			$this->render_setup_email( $token, $payload, $user, $error, $info );

			return;
		}

		$code   = isset( $_POST['code'] ) ? sanitize_text_field( wp_unslash( $_POST['code'] ) ) : '';
		$hash   = (string) ( $payload['email_code_hash'] ?? '' );
		$expiry = (int) ( $payload['email_code_expires_at'] ?? 0 );

		$outcome = $this->verify_with_limit(
			$token,
			$user,
			$code,
			static fn (): bool => EmailOtp::instance()->verify( $code, $hash, $expiry )
		);

		if ( self::CODE_LOCKED === $outcome ) {
			return;
		}

		if ( self::CODE_WRONG === $outcome ) {
			$this->render_setup_email( $token, $payload, $user, __( 'The code is incorrect or expired. Please try again.', 'radish-2fa' ), null );

			return;
		}

		$plain_codes = BackupCodes::instance()->generate();

		UserMeta::instance()->enroll_email( $user->ID );
		UserMeta::instance()->set_backup_code_hashes( $user->ID, BackupCodes::instance()->hash_all( $plain_codes ) );

		$this->advance_to_backup_codes( $token, $payload, $user, $plain_codes );
	}

	private function advance_to_backup_codes( string $token, array $payload, WP_User $user, array $plain_codes ): void {
		Nonce::instance()->update( $token, [
			'user_id'     => $user->ID,
			'mode'        => Nonce::MODE_BACKUP,
			'redirect_to' => $payload['redirect_to'] ?? admin_url(),
			'remember'    => ! empty( $payload['remember'] ),
			'plain_codes' => $plain_codes,
		] );

		$this->render_backup_codes( $token, [
			'plain_codes' => $plain_codes,
			'redirect_to' => $payload['redirect_to'] ?? admin_url(),
		] );
	}

	private function render_backup_codes( string $token, array $payload ): void {
		$this->render_template( 'backup-codes.php', [
			'token'       => $token,
			'plain_codes' => (array) ( $payload['plain_codes'] ?? [] ),
		] );
	}

	// ──────────────────────────────────────────────────────────────────────
	//  CHALLENGE
	// ──────────────────────────────────────────────────────────────────────

	private function render_challenge( string $token, array $payload, WP_User $user, ?string $error = null, ?string $info = null ): void {
		$method = UserMeta::instance()->get_method( $user->ID );

		if ( Method::EMAIL === $method ) {
			$payload = $this->ensure_email_code( $token, $payload, $user );
			$this->render_challenge_email( $token, $payload, $user, $error, $info );

			return;
		}

		// TOTP (default) and back-compat for users without an explicit method.
		$this->render_challenge_totp( $token, $payload, $user, $error );
	}

	private function render_challenge_totp( string $token, array $payload, WP_User $user, ?string $error ): void {
		$this->render_template( 'challenge.php', [
			'token' => $token,
			'user'  => $user,
			'error' => $error,
		] );
	}

	private function render_challenge_email( string $token, array $payload, WP_User $user, ?string $error, ?string $info ): void {
		$this->render_template( 'challenge-email.php', [
			'token'            => $token,
			'user'             => $user,
			'masked_email'     => $this->mask_email( (string) $user->user_email ),
			'error'            => $error,
			'info'             => $info,
			'cooldown_seconds' => EmailRateLimit::instance()->seconds_until_next_send( $user->ID ),
		] );
	}

	private function handle_challenge_post( string $token, array $payload, WP_User $user ): void {
		$method = UserMeta::instance()->get_method( $user->ID );

		if ( Method::EMAIL === $method ) {
			$this->handle_challenge_email_post( $token, $payload, $user );

			return;
		}

		$code = isset( $_POST['code'] ) ? sanitize_text_field( wp_unslash( $_POST['code'] ) ) : '';

		$outcome = $this->verify_with_limit(
			$token,
			$user,
			$code,
			fn (): bool => $this->verify_challenge_code( $user, $code, $payload )
		);

		if ( self::CODE_OK === $outcome ) {
			$this->complete_login( $token, $payload, $user );

			return;
		}

		if ( self::CODE_LOCKED === $outcome ) {
			return;
		}

		$this->render_challenge_totp(
			$token,
			$payload,
			$user,
			__( 'The code is incorrect. Please try again or use a backup code.', 'radish-2fa' )
		);
	}

	private function handle_challenge_email_post( string $token, array $payload, WP_User $user ): void {
		$action = isset( $_POST['r2fa_action'] ) ? sanitize_key( wp_unslash( $_POST['r2fa_action'] ) ) : 'verify';

		if ( 'resend' === $action ) {
			$payload = $this->resend_email_code( $token, $payload, $user );
			$info    = ! empty( $payload['email_code_hash'] )
				? __( 'A new code has been sent.', 'radish-2fa' )
				: null;
			$error   = empty( $payload['email_code_hash'] )
				? __( 'You have requested too many codes. Please wait a bit and try again.', 'radish-2fa' )
				: null;

			$this->render_challenge_email( $token, $payload, $user, $error, $info );

			return;
		}

		$code = isset( $_POST['code'] ) ? sanitize_text_field( wp_unslash( $_POST['code'] ) ) : '';

		$outcome = $this->verify_with_limit(
			$token,
			$user,
			$code,
			fn (): bool => $this->verify_challenge_code( $user, $code, $payload )
		);

		if ( self::CODE_OK === $outcome ) {
			$this->complete_login( $token, $payload, $user );

			return;
		}

		if ( self::CODE_LOCKED === $outcome ) {
			return;
		}

		$this->render_challenge_email(
			$token,
			$payload,
			$user,
			__( 'The code is incorrect or expired. Please try again or use a backup code.', 'radish-2fa' ),
			null
		);
	}

	/**
	 * Verifies a submitted challenge code against the user's enrolled method,
	 * with backup codes as a universal fallback.
	 */
	private function verify_challenge_code( WP_User $user, string $code, array $payload ): bool {
		$normalized = trim( $code );
		if ( '' === $normalized ) {
			return false;
		}

		$method      = UserMeta::instance()->get_method( $user->ID );
		$digits_only = preg_replace( '/\s+/', '', $normalized ) ?? '';

		if ( Method::EMAIL === $method ) {
			$hash   = (string) ( $payload['email_code_hash'] ?? '' );
			$expiry = (int) ( $payload['email_code_expires_at'] ?? 0 );
			if ( EmailOtp::instance()->verify( $digits_only, $hash, $expiry ) ) {
				return true;
			}
		} elseif ( ctype_digit( $digits_only ) && 6 === strlen( $digits_only ) ) {
			$secret = UserMeta::instance()->get_secret( $user->ID );
			if ( null !== $secret && Totp::instance()->verify( $secret, $digits_only ) ) {
				return true;
			}
		}

		// Backup-code fallback works regardless of method.
		$hashes = UserMeta::instance()->get_backup_code_hashes( $user->ID );
		$match  = BackupCodes::instance()->find_match( $normalized, $hashes );
		if ( null === $match ) {
			return false;
		}

		UserMeta::instance()->consume_backup_code( $user->ID, $match );

		return true;
	}

	/**
	 * Check one code under the attempt limit.
	 *
	 * The whole check runs under a per-user database lock, and the counters are
	 * first read inside it, so parallel requests can't each get a guess checked
	 * against the same count. When the attempts are used up the token is
	 * consumed and the locked page is rendered. An empty submission is no guess:
	 * it isn't checked or counted.
	 *
	 * @param callable():bool $verify Checks the code; may consume a backup code.
	 *
	 * @return string One of the CODE_* constants.
	 */
	private function verify_with_limit( string $token, WP_User $user, string $code, callable $verify ): string {
		if ( '' === trim( $code ) ) {
			return self::CODE_WRONG;
		}

		$limit = AttemptLimit::instance();

		// A parallel check of this user is still running after the lock timeout:
		// don't check this code at all.
		if ( ! $limit->acquire( $user->ID ) ) {
			return self::CODE_WRONG;
		}

		try {
			if ( AttemptLimit::is_exhausted( $limit->token_failures( $token ), $limit->user_failures( $user->ID ) ) ) {
				return $this->lock_out( $token );
			}

			if ( $verify() ) {
				return self::CODE_OK;
			}

			$user_failures  = $limit->record_failure( $user->ID );
			$token_failures = $limit->record_token_failure( $token );

			return AttemptLimit::is_exhausted( $token_failures, $user_failures )
				? $this->lock_out( $token )
				: self::CODE_WRONG;
		} finally {
			$limit->release( $user->ID );
		}
	}

	private function lock_out( string $token ): string {
		Nonce::instance()->consume( $token );
		$this->render_locked();

		return self::CODE_LOCKED;
	}

	// ──────────────────────────────────────────────────────────────────────
	//  EMAIL CODE LIFECYCLE
	// ──────────────────────────────────────────────────────────────────────

	/**
	 * Make sure the nonce holds a valid (unexpired) email code; send a new one
	 * on first arrival or if the previous one has expired.
	 */
	private function ensure_email_code( string $token, array $payload, WP_User $user ): array {
		$hash   = (string) ( $payload['email_code_hash'] ?? '' );
		$expiry = (int) ( $payload['email_code_expires_at'] ?? 0 );

		if ( '' !== $hash && $expiry > time() ) {
			return $payload;
		}

		return $this->send_email_code( $token, $payload, $user, $payload );
	}

	/**
	 * Send a new code, respecting rate limits. Returns the (possibly unchanged)
	 * payload after the attempt.
	 */
	private function resend_email_code( string $token, array $payload, WP_User $user ): array {
		return $this->send_email_code( $token, $payload, $user, $payload );
	}

	private function send_email_code( string $token, array $payload, WP_User $user, array $base ): array {
		if ( ! EmailRateLimit::instance()->can_send( $user->ID ) ) {
			return $base;
		}

		$plain  = EmailOtp::instance()->generate();
		$hash   = EmailOtp::instance()->hash( $plain );
		$expiry = time() + EmailOtp::TTL;

		if ( ! EmailMailer::instance()->send( $user, $plain ) ) {
			return $base;
		}

		EmailRateLimit::instance()->record_send( $user->ID );

		$updated = array_merge( $base, [
			'email_code_hash'       => $hash,
			'email_code_expires_at' => $expiry,
		] );
		Nonce::instance()->update( $token, $updated );

		return $updated;
	}

	// ──────────────────────────────────────────────────────────────────────
	//  HELPERS
	// ──────────────────────────────────────────────────────────────────────

	private function normalize_chosen_method( $stored, array $enabled ): ?string {
		if ( ! is_string( $stored ) || ! Method::is_valid( $stored ) ) {
			return null;
		}
		if ( ! in_array( $stored, $enabled, true ) ) {
			return null;
		}

		return $stored;
	}

	private function set_chosen_method( string $token, array $payload, string $method ): array {
		$updated = array_merge( $payload, [ 'chosen_method' => $method ] );
		Nonce::instance()->update( $token, $updated );

		return $updated;
	}

	private function clear_chosen_method( string $token, array $payload ): array {
		unset( $payload['chosen_method'], $payload['pending_secret'], $payload['email_code_hash'], $payload['email_code_expires_at'] );
		Nonce::instance()->update( $token, $payload );

		return $payload;
	}

	private function complete_login( string $token, array $payload, WP_User $user ): void {
		// Never emit an empty Location: wp_safe_redirect( '' ) sends no header
		// and strands the (now logged-in) user on a blank page. See RedirectTarget.
		$redirect_to = RedirectTarget::ensure( (string) ( $payload['redirect_to'] ?? '' ) );

		// Consume the nonce, but leave a receipt so a repeat of this very request
		// resolves to the destination instead of reporting an expired session.
		Nonce::instance()->complete( $token, $user->ID, $redirect_to );

		UserMeta::instance()->mark_used( $user->ID );
		// Successful verification proves it's really this user — drop the email
		// rate-limit so the next sign-in can immediately request a fresh code.
		EmailRateLimit::instance()->clear( $user->ID );
		AttemptLimit::instance()->clear( $user->ID );

		// Mark the new session as verified, so Enforcement can tell it apart from
		// a session that was created without passing 2FA.
		SessionGuard::instance()->set_verified_auth_cookie( $user, ! empty( $payload['remember'] ) );

		wp_safe_redirect( $redirect_to );
		exit;
	}

	/**
	 * A token that no longer resolves is most often a *repeat* of a request that
	 * already succeeded, so only fall back to the expired screen when there is
	 * genuinely nothing to resume. Redirecting also answers the repeated POST with
	 * a GET, which stops the browser from resubmitting it again.
	 */
	private function handle_stale_token( string $token, string $action ): void {
		$receipt  = Nonce::instance()->peek_completed( $token );
		$is_setup = Routes::ACTION_SETUP === $action;
		$target   = RedirectTarget::after_stale_token( $receipt, is_user_logged_in() );

		if ( null === $target ) {
			$this->render_expired( $is_setup );

			return;
		}

		// No receipt means setup never finished: the token expired or was lost
		// (an object cache flush takes every token with it). The redirect lands
		// on a new setup page with a new secret, so have that page say so.
		$user_id = get_current_user_id();
		if ( $is_setup && null === $receipt && ! UserMeta::instance()->is_enrolled( $user_id ) ) {
			UserMeta::instance()->mark_setup_restarted( $user_id );
		}

		wp_safe_redirect( $target );
	}

	/**
	 * @param bool $setup_expired Whether the expired token belonged to setup, so
	 *                            the page can warn about the code already scanned.
	 */
	private function render_expired( bool $setup_expired = false ): void {
		status_header( 410 );
		$this->render_template( 'expired.php', [ 'setup_expired' => $setup_expired ] );
	}

	private function render_locked(): void {
		status_header( 429 );
		$this->render_template( 'locked.php', [
			'minutes' => (int) ( AttemptLimit::WINDOW_SECONDS / MINUTE_IN_SECONDS ),
		] );
	}

	private function render_template( string $name, array $vars ): void {
		$theme_template = locate_template( [ 'radish-2fa/' . $name ] );
		$template       = '' !== $theme_template ? $theme_template : RADISH_2FA_DIR . 'templates/' . $name;

		if ( ! is_readable( $template ) ) {
			wp_die( esc_html__( 'Template missing.', 'radish-2fa' ), 500 );
		}

		$vars['css_url']   = RADISH_2FA_URL . 'assets/css/radish-2fa.css?v=' . RADISH_2FA_VERSION;
		$vars['site_name'] = get_bloginfo( 'name' );

		( static function ( string $__template, array $__vars ): void {
			extract( $__vars, EXTR_SKIP );
			require $__template;
		} )( $template, $vars );
	}

	/**
	 * Mask an email address for display: a******@example.com.
	 */
	private function mask_email( string $email ): string {
		if ( ! is_email( $email ) ) {
			return $email;
		}
		[ $local, $domain ] = explode( '@', $email, 2 );

		$visible = mb_substr( $local, 0, 1 );
		$masked  = $visible . str_repeat( '*', max( 1, mb_strlen( $local ) - 1 ) );

		return $masked . '@' . $domain;
	}

	private function __construct() {}
}
