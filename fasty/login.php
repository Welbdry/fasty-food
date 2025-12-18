<?php
require_once "db.php";
session_start();

$errors = [];
$info = "";

if (isset($_GET["registered"])) {
    $info = "Registered successfully. Please login.";
}

if ($_SERVER["REQUEST_METHOD"] === "POST") {
    $email    = trim($_POST["email"] ?? "");
    $password = $_POST["password"] ?? "";

    if (!filter_var($email, FILTER_VALIDATE_EMAIL)) $errors[] = "Please enter a valid email.";
    if ($password === "") $errors[] = "Password is required.";

    if (!$errors) {
        $stmt = $pdo->prepare("SELECT id, name, email, password_hash FROM users WHERE email = ?");
        $stmt->execute([$email]);
        $user = $stmt->fetch();

        if (!$user || !password_verify($password, $user["password_hash"])) {
            $errors[] = "Invalid email or password.";
        } else {
            // basic session
            $_SESSION["user_id"] = $user["id"];
            $_SESSION["user_name"] = $user["name"];
            $_SESSION["user_email"] = $user["email"];

            header("Location: index.php");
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
  <title>Login</title>
  <link rel="stylesheet" href="style.css">
</head>
<body>
  <div class="wrap">
    <div class="top">
      <h1>Login</h1>
      <div class="sub">Access your account.</div>
    </div>

    <?php if ($info): ?>
      <div class="msg ok"><strong style="color:var(--ok)"><?= htmlspecialchars($info) ?></strong></div>
    <?php endif; ?>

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
      <label>Email</label>
      <input name="email" type="email" required value="<?= htmlspecialchars($_POST["email"] ?? "") ?>"/>

      <label>Password</label>
      <input name="password" type="password" required />

      <button class="btn" type="submit">Login</button>
      <div class="hint">No account? <a href="register.php">Register</a></div>
    </form>
  </div>
</body>
</html>
