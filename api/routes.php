<?php

/**
 * Optional controller prefixes
 *
 * Maps a URI prefix to a controller name.
 * The controller owns all action URIs, HTTP methods, and auth rules.
 *
 * Authentication is always registered in index.php and cannot be removed.
 *
 * '/uri/prefix' => 'controllerName'
 */

return [
    '/api/sample' => 'Sample'
];
