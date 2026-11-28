<?php

/** @var \Illuminate\Database\Eloquent\Factory $factory */
$factory->define(Firewall_model::class, function (Faker\Generator $faker) {
    return [
        'allowdownloadsignedenabled' => $faker->boolean() ? 1 : 0,
        'allowsignedenabled' => $faker->boolean() ? 1 : 0,
        'applications' => json_encode(['com.apple.Safari' => 1, 'com.google.Chrome' => 1]),
        'firewallunload' => 0,
        'globalstate' => $faker->randomElement([0, 1, 2]),
        'loggingenabled' => $faker->boolean() ? 1 : 0,
        'loggingoption' => $faker->randomElement([0, 1, 2]),
        'services' => json_encode(['File Sharing (SMB)' => 1, 'Remote Login - SSH' => 1]),
        'stealthenabled' => $faker->boolean() ? 1 : 0,
        'version' => $faker->randomElement(['2.1.1', '3.0', '3.1']),
    ];
});
