<?php

use Illuminate\Database\Migrations\Migration;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\Schema;

return new class extends Migration
{
    public function up(): void
    {
        Schema::create('wallets', function (Blueprint $table) {
            $table->id();
            $table->foreignId('user_id');
            $table->integer('balance');
        });
        Schema::create('orders', function (Blueprint $table) {
            $table->string('id')->primary();
            $table->string('tenant_id');
            $table->string('label');
        });
        Schema::create('refunds', function (Blueprint $table) {
            $table->string('id')->primary();
            $table->string('status');
        });
    }
};
