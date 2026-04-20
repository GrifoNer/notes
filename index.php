<?php
session_start(); // Запускаем сессию один раз в самом начале

function getCsrfToken() { 
    if (!isset($_SESSION['csrf_token'])) {
        $_SESSION['csrf_token'] = bin2hex(random_bytes(32));
    }
    return $_SESSION['csrf_token'];
} // Получает текущий CSRF-токен из сессии

function regenerateCsrfToken() {
    $_SESSION['csrf_token'] = bin2hex(random_bytes(32));
    return $_SESSION['csrf_token'];
} // Принудительно создает НОВЫЙ CSRF-токен

function validateCsrfToken($token) {
    if (!isset($_SESSION['csrf_token']) || empty($token)) {
        return false;
    }
    return hash_equals($_SESSION['csrf_token'], $token);
} //  Проверяет, совпадает ли переданный токен с токеном в сессии

function csrfField() {
    return '<input type="hidden" name="csrf_token" value="' . htmlspecialchars(getCsrfToken()) . '">';
} // Генерирует HTML-поле для вставки CSRF-токена в форму

function checkCsrfOrDie($token) {
    if (!validateCsrfToken($token)) {
        error_log('CSRF attack detected from ' . ($_SERVER['REMOTE_ADDR'] ?? 'unknown'));
        die('Ошибка безопасности: CSRF-токен недействителен. Пожалуйста, обновите страницу и попробуйте снова.');
    }
} // Проверяет CSRF-токен и при ошибке полностью останавливает выполнение скрипта

$pdo = new PDO('sqlite:' . __DIR__ . '/database.sqlite');
$pdo->setAttribute(PDO::ATTR_ERRMODE, PDO::ERRMODE_EXCEPTION);

$pdo->exec("CREATE TABLE IF NOT EXISTS notes (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    title TEXT,
    body TEXT,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
)");

$editNote = null;

if (isset($_GET['edit'])) {
    $stmt = $pdo->prepare('SELECT * FROM notes WHERE id = ?');
    $stmt->execute([$_GET['edit']]);
    $editNote = $stmt->fetch();
}

// Обработка удаления через GET 
if (isset($_GET['delete'])) {
    $stmt = $pdo->prepare('DELETE FROM notes WHERE id = ?');
    $stmt->execute([$_GET['delete']]);
    regenerateCsrfToken(); // Регенерируем токен после изменения данных
    header('Location: /');
    exit;
}

// Обработка обновления заметки
if ($_SERVER['REQUEST_METHOD'] === 'POST' && isset($_POST['update_id'])) {
    checkCsrfOrDie($_POST['csrf_token'] ?? '');
    
    $stmt = $pdo->prepare('UPDATE notes SET title = ?, body = ? WHERE id = ?');
    $stmt->execute([$_POST['title'], $_POST['body'], $_POST['update_id']]);
    regenerateCsrfToken(); // Регенерируем токен после успешной операции
    header('Location: /');
    exit;
}

// Обработка создания новой заметки
if ($_SERVER['REQUEST_METHOD'] === 'POST' && isset($_POST['title']) && !isset($_POST['update_id']) && !isset($_POST['delete_id'])) {
    checkCsrfOrDie($_POST['csrf_token'] ?? '');
    
    $stmt = $pdo->prepare('INSERT INTO notes (title, body) VALUES (?, ?)');
    $stmt->execute([$_POST['title'], $_POST['body'] ?? '']);
    regenerateCsrfToken(); // Регенерируем токен после успешной операции
    header('Location: /');
    exit;
}

$notes = $pdo->query('SELECT * FROM notes ORDER BY created_at DESC')->fetchAll();
?>

<!DOCTYPE html>
<html>
<head>
    <meta charset="UTF-8">
    <title>Мои заметки</title>
    <style>
        body { 
            font-family: 'Segoe UI', Tahoma, Geneva, Verdana, sans-serif; 
            max-width: 800px; 
            margin: 0 auto; 
            padding: 20px; 
            background: #e8f0fe;
        }
        h1 { 
            color: #1a4d8c; 
            text-align: center; 
            font-weight: 500;
            letter-spacing: -0.5px;
        }
        
        form { 
            margin: 20px 0; 
            padding: 20px; 
            background: #ffffff; 
            border-radius: 16px; 
            box-shadow: 0 4px 12px rgba(0,0,0,0.08);
            border: 1px solid #dce5f0;
        }
        input, textarea { 
            width: 100%; 
            margin: 5px 0 15px 0; 
            padding: 12px; 
            box-sizing: border-box;
            border: 1px solid #cbdde9;
            border-radius: 12px;
            font-size: 14px;
            font-family: inherit;
            transition: all 0.2s ease;
        }
        input:focus, textarea:focus {
            outline: none;
            border-color: #4a9eff;
            box-shadow: 0 0 0 3px rgba(74,158,255,0.1);
        }
        textarea { resize: vertical; }
        
        button { 
            background: #2c7be5; 
            color: white; 
            padding: 10px 24px; 
            border: none; 
            cursor: pointer; 
            border-radius: 40px;
            font-size: 14px;
            font-weight: 500;
            transition: background 0.2s ease;
        }
        button:hover { background: #1a5bbf; }
        
        .cancel-btn {
            background: #8ba0b5;
            margin-left: 10px;
            text-decoration: none;
            display: inline-block;
            padding: 10px 24px;
            border-radius: 40px;
            color: white;
            font-weight: 500;
        }
        .cancel-btn:hover { background: #6c829c; }
        
        .note { 
            background: white; 
            margin: 16px 0; 
            padding: 18px; 
            border-radius: 20px; 
            box-shadow: 0 2px 8px rgba(0,0,0,0.05);
            border: 1px solid #e2edf7;
            transition: transform 0.1s ease, box-shadow 0.2s ease;
        }
        .note:hover {
            box-shadow: 0 6px 16px rgba(0,0,0,0.1);
        }
        .note h3 { 
            margin: 0 0 12px 0; 
            color: #1a4d8c; 
            font-weight: 600;
            font-size: 1.2rem;
        }
        .note p { 
            margin: 0 0 12px 0; 
            color: #2c3e4e; 
            line-height: 1.5; 
            font-size: 0.95rem;
        }
        .note small { 
            color: #8ba0b5; 
            font-size: 12px; 
        }
        
        .note-buttons {
            position: absolute;
            top: 18px;
            right: 18px;
        }
        .edit-btn {
            background: #2c7be5;
            color: white;
            border: none;
            padding: 6px 14px;
            border-radius: 40px;
            cursor: pointer;
            font-size: 12px;
            font-weight: 500;
            text-decoration: none;
            display: inline-block;
        }
        .edit-btn:hover { background: #1a5bbf; }
        
        .delete-btn {
            background: #e55c3c;
            color: white;
            border: none;
            padding: 6px 14px;
            border-radius: 40px;
            cursor: pointer;
            font-size: 12px;
            font-weight: 500;
            margin-left: 8px;
            text-decoration: none;
            display: inline-block;
        }
        .delete-btn:hover { background: #c74327; }
        
        .empty {
            text-align: center;
            color: #8ba0b5;
            padding: 48px 20px;
            background: white;
            border-radius: 28px;
            border: 1px dashed #cbdde9;
        }
        
        hr { margin: 30px 0; border: none; border-top: 2px dotted #cbdde9; }
        
        .edit-mode {
            background: #fef7e0;
            border-left: 5px solid #f5b042;
        }
        
        pre {
            background: #1e2a36;
            color: #d4eaff;
            padding: 18px;
            border-radius: 20px;
            overflow-x: auto;
            font-size: 13px;
            font-family: 'Fira Code', 'Cascadia Code', monospace;
        }
        
        .success-message {
            background: #dff0e6;
            color: #1f6e43;
            padding: 12px 18px;
            border-radius: 40px;
            margin-bottom: 20px;
            border-left: none;
            font-weight: 500;
        }
        
        .error-message {
            background: #fde9e7;
            color: #b13e2a;
            padding: 12px 18px;
            border-radius: 40px;
            margin-bottom: 20px;
            border-left: none;
            font-weight: 500;
        }
    </style>
</head>
<body>
    <h1>📝 Мои заметки</h1>
    
    <?php if (isset($_GET['success'])): ?>
        <div class="success-message">
            ✓ Операция успешно выполнена!
        </div>
    <?php endif; ?>
    
    <form method="POST" class="<?= $editNote ? 'edit-mode' : '' ?>">
        <?= csrfField() ?>
        <?php if ($editNote): ?>
            <h3>✏️ Редактирование заметки</h3>
            <input type="hidden" name="update_id" value="<?= htmlspecialchars($editNote['id']) ?>">
            <input type="text" name="title" value="<?= htmlspecialchars($editNote['title']) ?>" required>
            <textarea name="body" rows="3"><?= htmlspecialchars($editNote['body']) ?></textarea>
            <button type="submit">💾 Сохранить</button>
            <a href="/" class="cancel-btn">❌ Отмена</a>
        <?php else: ?>
            <h3>➕ Новая заметка</h3>
            <input type="text" name="title" placeholder="Заголовок" required>
            <textarea name="body" rows="3" placeholder="Текст заметки"></textarea>
            <button type="submit">✨ Создать</button>
        <?php endif; ?>
    </form>
    
    <h3>📋 Все заметки (<?= count($notes) ?>)</h3>
    
    <?php if (empty($notes)): ?>
        <div class="empty">
            <p>📭 Нет заметок. Создайте первую!</p>
        </div>
    <?php else: ?>
        <?php foreach ($notes as $note): ?>
            <div class="note">
                <div class="note-buttons">
                    <a href="?edit=<?= $note['id'] ?>" class="edit-btn">✏️ Редактировать</a>
                    <a href="?delete=<?= $note['id'] ?>" class="delete-btn" onclick="return confirm('Удалить заметку «<?= htmlspecialchars($note['title']) ?>»?')">🗑️ Удалить</a>
                </div>
                <h3><?= htmlspecialchars($note['title']) ?></h3>
                <p><?= nl2br(htmlspecialchars($note['body'])) ?></p>
                <small>🕒 Создано: <?= $note['created_at'] ?></small>
            </div>
        <?php endforeach; ?>
    <?php endif; ?>
    
    <hr>
    
    <h3>📚 Примеры PDO запросов:</h3>
    <pre>
// SELECT все заметки
$notes = $pdo->query('SELECT * FROM notes ORDER BY created_at DESC')->fetchAll();

// SELECT одна заметка
$stmt = $pdo->prepare('SELECT * FROM notes WHERE id = ?');
$stmt->execute([$id]);
$note = $stmt->fetch();

// INSERT новая заметка
$stmt = $pdo->prepare('INSERT INTO notes (title, body) VALUES (?, ?)');
$stmt->execute([$title, $body]);
$newId = $pdo->lastInsertId();

// UPDATE заметка
$stmt = $pdo->prepare('UPDATE notes SET title = ?, body = ? WHERE id = ?');
$stmt->execute([$title, $body, $id]);
$updated = $stmt->rowCount();

// DELETE заметка
$stmt = $pdo->prepare('DELETE FROM notes WHERE id = ?');
$stmt->execute([$id]);
$deleted = $stmt->rowCount();
    </pre>
</body>
</html>