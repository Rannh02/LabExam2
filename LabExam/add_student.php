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

if(!isset($_SESSION['user'])){
    header("Location: login.php");
    exit();
}

$success = "";
$error = "";

// validation limits
$MAX_STUDENT_ID = 50;
$MAX_FULLNAME = 100;
$MAX_EMAIL = 100;
$MAX_COURSE = 100;
$MAX_COURSE_DESC = 255;

if($_SERVER['REQUEST_METHOD'] === 'POST' && isset($_POST['add'])){
    // CSRF
    if(!isset($_POST['csrf_token']) || !csrf_validate($_POST['csrf_token'])){
        $error = "Invalid request (CSRF).";
    } else {
        $student_id = substr(trim($_POST['student_id'] ?? ''), 0, $MAX_STUDENT_ID);
        $fullname = substr(trim($_POST['fullname'] ?? ''), 0, $MAX_FULLNAME);
        $email = substr(trim($_POST['email'] ?? ''), 0, $MAX_EMAIL);
        $course = substr(trim($_POST['course'] ?? ''), 0, $MAX_COURSE);
        $course_description = substr(trim($_POST['course_description'] ?? ''), 0, $MAX_COURSE_DESC);

        // Validate input
        if(empty($student_id) || empty($fullname) || empty($email) || empty($course)){
            $error = "All fields are required.";
        } else if(!filter_var($email, FILTER_VALIDATE_EMAIL)){
            $error = "Please enter a valid email address.";
        } else {
            // Use prepared statement to prevent SQL injection
            $stmt = $conn->prepare("INSERT INTO students (student_id, fullname, email, course, course_description) VALUES (?, ?, ?, ?, ?)");
            
            if($stmt){
                $stmt->bind_param("sssss", $student_id, $fullname, $email, $course, $course_description);
                
                if($stmt->execute()){
                    $success = "Student added successfully!";
                    $student_id = "";
                    $fullname = "";
                    $email = "";
                    $course = "";
                    $course_description = "";
                } else {
                    $error = "Error adding student: " . $stmt->error;
                }
                $stmt->close();
            } else {
                $error = "Database error: " . $conn->error;
            }
        }
    }
}
?>

<!DOCTYPE html>
<html>
<head>
<title>Add Student</title>
<link rel="stylesheet" href="style.css">
</head>
<body>

<h2>Add Student</h2>
<a href="dashboard.php">Back to Dashboard</a>

<?php if($error): ?>
    <div class="error"><?php echo htmlspecialchars($error); ?></div>
<?php endif; ?>

<?php if($success): ?>
    <div class="success"><?php echo htmlspecialchars($success); ?></div>
<?php endif; ?>

<form method="POST" class="form-container">
    <input type="hidden" name="csrf_token" value="<?php echo htmlspecialchars(csrf_token()); ?>">
    <div class="form-group">
        <label>Student ID:</label>
        <input type="number" name="student_id" value="<?php echo htmlspecialchars($student_id ?? ''); ?>" required>
    </div>
    <div class="form-group">
        <label>Full Name:</label>
        <input type="text" name="fullname" value="<?php echo htmlspecialchars($fullname ?? ''); ?>" required>
    </div>
    <div class="form-group">
        <label>Email:</label>
        <input type="email" name="email" value="<?php echo htmlspecialchars($email ?? ''); ?>" required>
    </div>
    <div class="form-group">
        <label>Course:</label>
        <input type="text" name="course" value="<?php echo htmlspecialchars($course ?? ''); ?>" required>
    </div>
    <div class="form-group">
        <label>Course Description:</label>
        <textarea name="course_description"><?php echo htmlspecialchars($course_description ?? ''); ?></textarea>
    </div>
    <button type="submit" name="add">Add Student</button>
</form>

</body>
</html>