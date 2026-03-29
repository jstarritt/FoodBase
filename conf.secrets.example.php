<?php

// Copy this file to conf.secrets.php (one directory above your web root / API folder)
// and fill in your real values.
//
// Recommended placement on shared hosting:
//   /home/username/conf.secrets.php        <-- here (not publicly accessible)
//   /home/username/public_html/api/        <-- your API lives here
//
// conf.php resolves this file as: __DIR__ . '/../conf.secrets.php'
// Adjust that path in conf.php if your folder structure differs.

return [
    'jwt_secret'  => 'replace-with-a-long-random-string',
    'db_host'     => 'localhost',
    'db_database' => 'your_database_name',
    'db_username' => 'your_database_username',
    'db_password' => 'your_database_password',
    'db_port'     => 3306,
];
