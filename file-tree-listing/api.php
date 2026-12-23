<?php
declare(strict_types=1);

/*
 * api.php
 * Scans the ../PDFs/ folder, one level above this script (its contents are
 * the top level of the tree), builds a tree of folders that contain files of
 * the allowed types, fills template.html and writes index.html.
 * Called with POST by the Refresh button (via fetch in template.html).
 * Always answers with JSON:
 *   200 {"status":"ok","updated":"..."}           refresh done
 *   405 / 409 / 500 {"status":"error","error":"..."}  something went wrong
 * Each PDF gets a data-path attribute: LINK_PATH_PREFIX + its path inside
 * the scanned folder (by default ../PDFs/..., a path from this script's folder);
 * the script in template.html turns it into the viewer link.
 * Every request and every error is appended to logs.txt in getLogDirectory().
 */

// ---------------------------------------------------------------------------
// Configuration
// ---------------------------------------------------------------------------

// File types to show (lowercase, without the dot).
const ALLOWED_EXTENSIONS = ['pdf'];

// Skipped at every level.
const SKIP_EVERYWHERE = ['.git', '.gitignore'];

// Folder to scan, relative to this script's folder. Its contents are shown as the top level.
const SCAN_DIR_PATH = '../PDFs';
const SCAN_DIR      = __DIR__ . '/' . SCAN_DIR_PATH;

// Put in front of each file's path in data-path (the links), e.g. '/PDFs'
// gives /PDFs/folder/file.pdf. Use '' to add nothing.
const LINK_PATH_PREFIX = '/PDFs';

const TEMPLATE_FILE = __DIR__ . '/template.html';
const OUTPUT_FILE   = __DIR__ . '/index.html';
const TEMP_FILE     = __DIR__ . '/index.html.temp';
const LOCK_FILE     = __DIR__ . '/api.lock';
const LOG_FILE_NAME = 'logs.txt';

// ---------------------------------------------------------------------------
// Main
// ---------------------------------------------------------------------------

logRequest();

if (($_SERVER['REQUEST_METHOD'] ?? '') !== 'POST') {
    header('Allow: POST');
    respondError(405, 'Method not allowed. Use POST.');
}

$lock = @fopen(LOCK_FILE, 'c');
if ($lock === false) {
    respondError(500, 'Could not open the lock file (api.lock).');
}

// Another refresh is already running (for example started by someone else).
if (!flock($lock, LOCK_EX | LOCK_NB)) {
    fclose($lock);
    respondError(409, 'A refresh is already running. Please try again in a moment.');
}

try {
    if (!is_dir(SCAN_DIR)) {
        throw new RuntimeException('Folder not found: ' . SCAN_DIR_PATH . '/');
    }

    $tree = trim(buildTree(SCAN_DIR, '', 3));
    if ($tree === '') {
        $tree = '<p class="empty">No matching files found.</p>';
    }

    $template = @file_get_contents(TEMPLATE_FILE);
    if ($template === false) {
        throw new RuntimeException('Could not read template.html.');
    }

    $updated = date('Y-m-d H:i:s');
    $html    = str_replace(
        ['{{UPDATED}}', '{{TREE}}'],
        [e($updated), $tree],
        $template
    );

    // Write to a temp file first, then swap it in so visitors never see a half-written page.
    if (@file_put_contents(TEMP_FILE, $html) === false) {
        throw new RuntimeException('Could not write index.html.temp.');
    }
    if (!@rename(TEMP_FILE, OUTPUT_FILE)) {
        @unlink(TEMP_FILE);
        throw new RuntimeException('Could not replace index.html.');
    }
} catch (Throwable $ex) {
    flock($lock, LOCK_UN);
    fclose($lock);
    respondError(500, $ex->getMessage());
}

flock($lock, LOCK_UN);
fclose($lock);
logLine('Result: OK, index.html updated');
respond(200, ['status' => 'ok', 'updated' => $updated]);

// ---------------------------------------------------------------------------
// Functions
// ---------------------------------------------------------------------------

/**
 * Returns the HTML for one folder's contents, or '' if it has no matching
 * files anywhere inside it (so empty folders are left out).
 * $relPath is the folder's path relative to SCAN_DIR ('' for the top folder).
 */
function buildTree(string $dir, string $relPath, int $depth): string
{
    $isRoot = ($relPath === '');

    $entries = @scandir($dir);
    if ($entries === false) {
        return '';
    }

    $dirs  = [];
    $files = [];

    foreach ($entries as $name) {
        if ($name === '.' || $name === '..') {
            continue;
        }
        if (in_array($name, SKIP_EVERYWHERE, true)) {
            continue;
        }

        $path = $dir . DIRECTORY_SEPARATOR . $name;

        if (is_dir($path)) {
            // Symlinked folders are skipped to avoid endless loops.
            if (!is_link($path)) {
                $dirs[] = $name;
            }
        } elseif (is_file($path) && hasAllowedExtension($name)) {
            $files[] = $name;
        }
    }

    natcasesort($dirs);
    natcasesort($files);

    $pad  = str_repeat('    ', $depth);
    $html = '';

    foreach ($dirs as $name) {
        $childRel = $isRoot ? $name : $relPath . '/' . $name;
        $inner    = buildTree($dir . DIRECTORY_SEPARATOR . $name, $childRel, $depth + 1);
        if ($inner === '') {
            continue; // nothing to show inside this folder
        }
        $html .= $pad . "<details>\n"
               . $pad . '    <summary>' . e($name) . "</summary>\n"
               . $inner
               . $pad . "</details>\n";
    }

    if ($files) {
        $html .= $pad . "<ul class=\"files\">\n";
        foreach ($files as $name) {
            $fileRel = $isRoot ? $name : $relPath . '/' . $name;
            $linkPath = LINK_PATH_PREFIX === '' ? $fileRel : rtrim(LINK_PATH_PREFIX, '/') . '/' . $fileRel;
            $html .= $pad . '    <li><a data-path="' . e($linkPath) . '" target="_blank" rel="noopener">'
                   . e($name) . "</a></li>\n";
        }
        $html .= $pad . "</ul>\n";
    }

    return $html;
}

function hasAllowedExtension(string $name): bool
{
    $ext = strtolower(pathinfo($name, PATHINFO_EXTENSION));
    return $ext !== '' && in_array($ext, ALLOWED_EXTENSIONS, true);
}

/** Escapes text for safe use inside HTML. */
function e(string $text): string
{
    return htmlspecialchars($text, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');
}

function respond(int $code, array $data): never
{
    http_response_code($code);
    header('Content-Type: application/json; charset=UTF-8');
    header('Cache-Control: no-store');
    echo json_encode($data, JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES | JSON_INVALID_UTF8_SUBSTITUTE);
    exit;
}

function respondError(int $code, string $message): never
{
    logLine('Error (' . $code . '): ' . $message);
    respond($code, ['status' => 'error', 'error' => $message]);
}

// ---------------------------------------------------------------------------
// Logging
// ---------------------------------------------------------------------------

function getLogDirectory(): string
{
    if (PHP_OS_FAMILY === 'Windows') {
        $baseDirectory = getenv('USERPROFILE');

        if ($baseDirectory === false || $baseDirectory === '') {
            $baseDirectory = $_SERVER['USERPROFILE'] ?? '';
        }
    } else {
        $baseDirectory = getenv('HOME');

        if ($baseDirectory === false || $baseDirectory === '') {
            $baseDirectory = $_SERVER['HOME'] ?? '';
        }
    }

    if ($baseDirectory === '') {
        $baseDirectory = sys_get_temp_dir();
    }

    return rtrim($baseDirectory, DIRECTORY_SEPARATOR) . DIRECTORY_SEPARATOR . '.file-tree-listing';
}

/** Starts a new entry in logs.txt for this request. */
function logRequest(): void
{
    logLine(
        "\n=== REQUEST " . date('Y-m-d H:i:s') . " ===\n"
        . 'Client IP: ' . ($_SERVER['REMOTE_ADDR'] ?? 'unknown')
    );
}

/**
 * Appends one line to logs.txt. Logging must never break the refresh,
 * so any failure here (folder not writable, etc.) is silently ignored.
 */
function logLine(string $line): void
{
    $directory = getLogDirectory();

    if (!is_dir($directory)) {
        @mkdir($directory, 0700, true);
    }

    @file_put_contents(
        $directory . DIRECTORY_SEPARATOR . LOG_FILE_NAME,
        $line . "\n",
        FILE_APPEND | LOCK_EX
    );
}