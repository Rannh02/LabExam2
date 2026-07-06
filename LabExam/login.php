<?php
// Set secure-ish session cookie params (Secure should be enabled on HTTPS)
session_set_cookie_params([
    'lifetime' => 0,
    'path' => '/',
    'domain' => '',
    'secure' => false,
    'httponly' => true,
    'samesite' => 'Lax'
]);
session_start();
include("db.php");
include_once('csrf.php');

$error = "";

// rate limit parameters
$MAX_ATTEMPTS = 5;
$LOCK_WINDOW_MINUTES = 15;

if($_SERVER['REQUEST_METHOD'] === 'POST' && isset($_POST['login'])){
    // CSRF check
    if(!isset($_POST['csrf_token']) || !csrf_validate($_POST['csrf_token'])){
        $error = "Invalid request (CSRF).";
    } else {
        $username = trim($_POST['username'] ?? '');
        $password = $_POST['password'] ?? '';

        // Basic validation
        if(empty($username) || empty($password)){
            $error = "Username and password are required.";
        } else {
            // Check recent failed attempts (if table exists). If prepare fails, skip rate limiting.
            $attempts = 0;
            $rl_stmt = $conn->prepare("SELECT COUNT(*) as cnt FROM login_attempts WHERE username = ? AND attempt_time > (NOW() - INTERVAL ? MINUTE)");
            if($rl_stmt){
                $rl_stmt->bind_param('si', $username, $LOCK_WINDOW_MINUTES);
                if($rl_stmt->execute()){
                    $res = $rl_stmt->get_result();
                    if($res){
                        $row = $res->fetch_assoc();
                        $attempts = intval($row['cnt'] ?? 0);
                    }
                } else {
                    error_log('login: failed to execute rate-limit query: ' . $rl_stmt->error);
                }
                $rl_stmt->close();
            } else {
                // table might not exist; log and continue without rate limiting
                error_log('login: rate-limit table missing or prepare failed: ' . $conn->error);
            }

            if($attempts >= $MAX_ATTEMPTS){
                $error = "Too many failed attempts. Please try again later.";
            } else {
                // Fetch user
                $stmt = $conn->prepare("SELECT id, username, password FROM users WHERE username = ?");
                $stmt->bind_param("s", $username);
                $stmt->execute();
                $result = $stmt->get_result();

                if($result && $result->num_rows > 0){
                    $user = $result->fetch_assoc();
                    $dbhash = $user['password'];
                    if(!empty($dbhash) && password_verify($password, $dbhash)){
                        
                        session_regenerate_id(true);
                        $_SESSION['user'] = $username;
                        $_SESSION['user_id'] = $user['id'];

                       
                        $d = $conn->prepare("DELETE FROM login_attempts WHERE username = ?");
                        $d->bind_param('s', $username);
                        $d->execute();
                        $d->close();

                        header("Location: dashboard.php");
                        exit();
                    }
                }

                // record failed attempt for invalid user or invalid password
                $ip = $_SERVER['REMOTE_ADDR'] ?? '0.0.0.0';
                $i = $conn->prepare("INSERT INTO login_attempts (username, ip, attempt_time) VALUES (?, ?, NOW())");
                if($i){
                    $i->bind_param('ss', $username, $ip);
                    if(!$i->execute()){
                        error_log('login: failed to record failed attempt: ' . $i->error);
                    }
                    $i->close();
                } else {
                    error_log('login: failed to prepare failed attempt insert: ' . $conn->error);
                }
                $error = "Invalid username or password.";
                $stmt->close();
            }
        }
    }
}
?>

<!DOCTYPE html>
<html>
<head>
    <title>Login</title>
    <link rel="stylesheet" href="style.css">
</head>
<body>

<div class="container">
    <h2>Admin Login</h2>
    
    <?php if($error): ?>
        <div class="error"><?php echo htmlspecialchars($error); ?></div>
    <?php endif; ?>

    <form method="POST">
        <input type="hidden" name="csrf_token" value="<?php echo htmlspecialchars(csrf_token()); ?>">
        <input type="text" name="username" placeholder="Username" required><br>
        <input type="password" name="password" placeholder="Password" required><br>
        <button type="submit" name="login">Login</button>
    </form>
</div>

</body>
</html>