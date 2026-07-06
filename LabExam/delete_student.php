<?php
// session cookie params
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

// Check if user is logged in
if(!isset($_SESSION['user'])){
    header("Location: login.php");
    exit();
}

// Only accept POST
if($_SERVER['REQUEST_METHOD'] !== 'POST'){
    header("Location: dashboard.php");
    exit();
}

// CSRF validation
if(!isset($_POST['csrf_token']) || !csrf_validate($_POST['csrf_token'])){
    header("Location: dashboard.php?error=csrf");
    exit();
}

// Check if ID is provided
if(!isset($_POST['id']) || empty($_POST['id'])){
    header("Location: dashboard.php");
    exit();
}

$id = $_POST['id'];

// Validate that ID is an integer
if(!is_numeric($id)){
    header("Location: dashboard.php");
    exit();
}

// Use prepared statement to prevent SQL injection
$stmt = $conn->prepare("DELETE FROM students WHERE id = ?");
$stmt->bind_param("i", $id);

if($stmt->execute()){
    $stmt->close();
    header("Location: dashboard.php?message=deleted");
} else {
    $stmt->close();
    header("Location: dashboard.php?error=delete_failed");
}
exit();
?>
