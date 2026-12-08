<?php

declare(strict_types=1);

namespace Glpi\Controller { abstract class AbstractController {} }
namespace Symfony\Component\HttpFoundation {
    final class ParameterBag {
        public function __construct(private array $values = []) {}
        public function getString(string $key, string $default = ''): string {
            $value = $this->values[$key] ?? $default;
            return is_scalar($value) ? (string) $value : $default;
        }
        public function getInt(string $key, int $default = 0): int { return is_numeric($this->values[$key] ?? null) ? (int) $this->values[$key] : $default; }
    }
    class Request {
        public ParameterBag $request;
        public function __construct(array $values = []) { $this->request = new ParameterBag($values); }
    }
}

namespace {
    define('CREATE', 1);
    define('UPDATE', 2);
    // Minimal GLPI Document symbol required by canUseServerUpload().
    class Document {
        public static string $rightname = 'document';
    }
    class CommonDBTM {
        public static bool $canUpdate = true;
        public function can(int $id, int $right): bool { return $id > 0 && $right === UPDATE && self::$canUpdate; }
    }
    class TestTargetItem extends CommonDBTM {}
    class Session {
        public static bool $canCreateDocuments = true;
        public static function haveRight(string $right, int $permission): bool {
            return $right === 'document' && $permission === CREATE && self::$canCreateDocuments;
        }
    }
    require_once __DIR__ . '/../src/Controller/VirusTotalScanController.php';
    $method = new ReflectionMethod(GlpiPlugin\Securescan\Controller\VirusTotalScanController::class, 'canUseServerUpload');
    $method->setAccessible(true);
    $checks = 0;
    $failures = 0;
    $check = static function (string $label, bool $passed) use (&$checks, &$failures): void {
        $checks++;
        if (!$passed) $failures++;
        fwrite($passed ? STDOUT : STDERR, ($passed ? 'PASS: ' : 'FAIL: ') . $label . PHP_EOL);
    };
    Session::$canCreateDocuments = false;
    $check('server upload is denied without GLPI Document create permission', $method->invoke(null, new Symfony\Component\HttpFoundation\Request()) === false);
    Session::$canCreateDocuments = true;
    $check('standalone Document upload is allowed with Document create permission', $method->invoke(null, new Symfony\Component\HttpFoundation\Request()) === true);
    $boundRequest = new Symfony\Component\HttpFoundation\Request(['target_itemtype' => TestTargetItem::class, 'target_items_id' => '42']);
    CommonDBTM::$canUpdate = true;
    $check('server upload is bound to an item the requester can update', $method->invoke(null, $boundRequest) === true);
    CommonDBTM::$canUpdate = false;
    $check('server upload is denied when the requester cannot update its target item', $method->invoke(null, $boundRequest) === false);
    CommonDBTM::$canUpdate = true;
    $invalidType = new Symfony\Component\HttpFoundation\Request(['target_itemtype' => 'stdClass', 'target_items_id' => '42']);
    $check('untrusted non-GLPI item types are rejected', $method->invoke(null, $invalidType) === false);
    fwrite(STDOUT, sprintf("\n%d tests, %d failures\n", $checks, $failures));
    exit($failures === 0 ? 0 : 1);
}
