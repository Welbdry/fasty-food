<?php
require_once "db.php";
session_start();

$errors = [];
$success = "";

if ($_SERVER["REQUEST_METHOD"] === "POST") {
    $name     = trim($_POST["name"] ?? "");
    $email    = trim($_POST["email"] ?? "");
    $password = $_POST["password"] ?? "";
    $confirm  = $_POST["confirm"] ?? "";

    if ($name === "" || mb_strlen($name) < 3) $errors[] = "Name must be at least 3 characters.";
    if (!filter_var($email, FILTER_VALIDATE_EMAIL)) $errors[] = "Please enter a valid email.";
    if (strlen($password) < 8) $errors[] = "Password must be at least 8 characters.";
    if ($password !== $confirm) $errors[] = "Passwords do not match.";

    if (!$errors) {
        $stmt = $pdo->prepare("SELECT id FROM users WHERE email = ?");
        $stmt->execute([$email]);
        if ($stmt->fetch()) {
            $errors[] = "Email already registered.";
        } else {
            $hash = password_hash($password, PASSWORD_BCRYPT);
            $stmt = $pdo->prepare("INSERT INTO users (name, email, password_hash) VALUES (?, ?, ?)");
            $stmt->execute([$name, $email, $hash]);

            header("Location: login.php?registered=1");
            exit;
        }
    }
}
?>
<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>Register</title>
  <link rel="stylesheet" href="style.css">
</head>
<body>
  <div class="wrap">
    <div class="top">
      <h1>Create Account</h1>
      <div class="sub">Register with your details.</div>
    </div>

    <?php if ($errors): ?>
      <div class="msg err">
        <strong style="color:var(--danger)">Fix the following:</strong>
        <ul>
          <?php foreach ($errors as $e): ?>
            <li><?= htmlspecialchars($e) ?></li>
          <?php endforeach; ?>
        </ul>
      </div>
    <?php endif; ?>

    <form method="post" autocomplete="off">
      <label>Full Name</label>
      <input name="name" type="text" required value="<?= htmlspecialchars($_POST["name"] ?? "") ?>"/>

      <label>Email</label>
      <input name="email" type="email" required value="<?= htmlspecialchars($_POST["email"] ?? "") ?>"/>

      <label>Password</label>
      <input name="password" type="password" required minlength="8" />

      <label>Confirm Password</label>
      <input name="confirm" type="password" required minlength="8" />

      <button class="btn" type="submit">Register</button>
      <div class="hint">Already have an account? <a href="login.php">Login</a></div>
    </form>
  </div>
</body>
</html>
