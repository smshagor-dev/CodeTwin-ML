<?php

use Illuminate\Database\Migrations\Migration;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\Schema;

return new class extends Migration
{
    public function up(): void
    {
        Schema::create('users', function (Blueprint $table) {
            $table->id();
            $table->string('name');
            $table->string('email')->unique();
            $table->string('password');
            $table->string('role');
            $table->string('tenant_id');
            // Synthetic delegation: this user may view the orders of the referenced user.
            $table->unsignedBigInteger('delegate_for')->nullable();
            $table->timestamps();
        });
        Schema::create('api_tokens', function (Blueprint $table) {
            $table->id();
            $table->foreignId('user_id')->constrained();
            $table->string('token_hash', 64)->unique();
            $table->timestamp('expires_at')->nullable();
            $table->timestamps();
        });
        Schema::create('orders', function (Blueprint $table) {
            $table->id();
            $table->string('reference')->unique();
            $table->string('tenant_id');
            $table->foreignId('user_id')->constrained();
            $table->string('sku');
            $table->unsignedInteger('amount_cents');
            $table->string('status');
            $table->string('note')->nullable();
            $table->timestamps();
        });
        Schema::create('payments', function (Blueprint $table) {
            $table->id();
            $table->foreignId('order_id')->constrained();
            $table->string('tenant_id');
            $table->string('provider');
            $table->string('provider_ref');
            $table->string('status');
            $table->unsignedInteger('amount_cents');
            $table->timestamp('settled_at')->nullable();
            $table->timestamps();
        });
        Schema::create('wallet_entries', function (Blueprint $table) {
            $table->id();
            $table->foreignId('user_id')->constrained();
            $table->foreignId('order_id')->nullable()->constrained();
            $table->string('tenant_id');
            $table->string('kind');
            $table->integer('amount_cents');
            $table->timestamps();
        });
        Schema::create('refunds', function (Blueprint $table) {
            $table->id();
            $table->foreignId('order_id')->constrained();
            $table->string('tenant_id');
            $table->foreignId('requested_by')->constrained('users');
            $table->foreignId('approved_by')->nullable()->constrained('users');
            $table->string('status');
            $table->unsignedInteger('amount_cents');
            $table->timestamps();
        });
        Schema::create('workspaces', function (Blueprint $table) {
            $table->id();
            $table->string('reference')->unique();
            $table->string('tenant_id');
            $table->foreignId('owner_id')->constrained('users');
            $table->string('plan');
            $table->unsignedInteger('quota_limit');
            $table->timestamps();
        });
        Schema::create('subscriptions', function (Blueprint $table) {
            $table->id();
            $table->foreignId('workspace_id')->constrained();
            $table->string('tenant_id');
            $table->string('plan');
            $table->string('status');
            $table->string('payment_ref');
            $table->timestamps();
        });
        Schema::create('usage_records', function (Blueprint $table) {
            $table->id();
            $table->foreignId('workspace_id')->constrained();
            $table->string('tenant_id');
            $table->string('route');
            $table->timestamps();
        });
        Schema::create('exports', function (Blueprint $table) {
            $table->id();
            $table->foreignId('workspace_id')->constrained();
            $table->string('tenant_id');
            $table->string('format');
            $table->timestamps();
        });
    }

    public function down(): void
    {
        foreach (['exports', 'usage_records', 'subscriptions', 'workspaces', 'refunds', 'wallet_entries', 'payments', 'orders', 'api_tokens', 'users'] as $table) {
            Schema::dropIfExists($table);
        }
    }
};
