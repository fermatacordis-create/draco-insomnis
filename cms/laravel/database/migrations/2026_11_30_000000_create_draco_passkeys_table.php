<?php

use Illuminate\Database\Migrations\Migration;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\Schema;

/** Draco Insomnis: passkeys (docs/adr/0009). Only public keys are kept; the handle is not the user's ID. */
return new class extends Migration
{
    public function getConnection(): ?string
    {
        return config('draco.connection');
    }

    public function up(): void
    {
        Schema::create('draco_passkeys', function (Blueprint $table) {
            $table->id();
            $table->unsignedBigInteger('user_id')->index();
            // SHA-256 of the credential ID, unique per site (an ID can be up to 1023 bytes).
            $table->char('credential_hash', 64)->unique();
            $table->text('credential_id');
            $table->text('public_key');
            $table->smallInteger('alg');
            $table->unsignedBigInteger('sign_count')->default(0);
            $table->string('name', 60);
            $table->boolean('user_verified')->default(false);
            $table->boolean('backup_eligible')->default(false);
            $table->boolean('backed_up')->default(false);
            $table->string('aaguid', 32)->default('');
            $table->dateTime('last_used_at')->nullable();
            $table->dateTime('created_at');
        });

        Schema::create('draco_passkey_handles', function (Blueprint $table) {
            $table->unsignedBigInteger('user_id')->primary();
            $table->char('handle', 43)->unique();
        });
    }

    public function down(): void
    {
        Schema::dropIfExists('draco_passkey_handles');
        Schema::dropIfExists('draco_passkeys');
    }
};
