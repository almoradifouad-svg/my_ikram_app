<?php
/**
 * ======================================
 *  Ekram System - Main Router
 *  نقطة الدخول الرئيسية للنظام
 * ======================================
 */

require_once __DIR__ . '/includes/session.php';
require_once __DIR__ . '/includes/helpers.php';
require_once __DIR__ . '/config/db.php';

// ============================================================
// حماية الجلسة الواحدة: لا يُسمح لنفس الحساب بالدخول من جهازين
// ============================================================
if (isLoggedIn() && isset($_SESSION['user_id'])) {
    $dbVal = getConnection();
    
    // إذا كان المستخدم مسجل دخول لكن ليس لديه توكن في الجلسة بعد (جلسة قديمة) → أنشئ له توكن
    if (empty($_SESSION['auth_token_check'])) {
        $newToken = bin2hex(random_bytes(32));
        $_SESSION['auth_token_check'] = $newToken;
        $upStmt = $dbVal->prepare("UPDATE users SET session_token = :token WHERE id = :id AND (session_token IS NULL OR session_token = '')");
        $upStmt->execute([':token' => $newToken, ':id' => $_SESSION['user_id']]);
    }
    
    // جلب التوكن المحفوظ في قاعدة البيانات
    $stmtVal = $dbVal->prepare("SELECT session_token FROM users WHERE id = :id");
    $stmtVal->execute([':id' => $_SESSION['user_id']]);
    $dbToken = $stmtVal->fetchColumn();
    
    // إذا التوكن في قاعدة البيانات مختلف عن الموجود في جلستي → شخص آخر دخل بحسابي
    if (!empty($dbToken) && $dbToken !== $_SESSION['auth_token_check']) {
        // أنهِ هذه الجلسة فوراً
        $kickedUserId = $_SESSION['user_id'];
        destroySession();
        if (session_status() === PHP_SESSION_NONE) { @session_start(); }
        setFlash('error', '⚠️ تم تسجيل الدخول إلى حسابك من جهاز آخر. تم إنهاء هذه الجلسة لحماية حسابك. إذا لم تكن أنت، قم بتغيير كلمة المرور فوراً.');
        redirect('index.php?page=login');
    }
}

$page = $_GET['page'] ?? 'login';
$action = $_GET['action'] ?? 'index';

// إذا لم يكن المستخدم مسجّل دخول ولم يكن في صفحة login أو register → أرسله لتسجيل الدخول
if (!isLoggedIn() && !in_array($page, ['login', 'register'])) {
    redirect('index.php?page=login');
}

switch ($page) {

    // ==============================
    // تسجيل الدخول
    // ==============================
    case 'login':
        require_once __DIR__ . '/controllers/AuthController.php';
        $auth = new AuthController();
        if ($action === 'authenticate') {
            $auth->login();
        } else {
            $auth->showLogin();
        }
        break;

    // ==============================
    // تسجيل حساب جديد
    // ==============================
    case 'register':
        require_once __DIR__ . '/controllers/AuthController.php';
        $auth = new AuthController();
        if ($action === 'store') {
            $auth->register();
        } else {
            $auth->showRegister();
        }
        break;

    // ==============================
    // تسجيل الخروج
    // ==============================
    case 'logout':
        require_once __DIR__ . '/controllers/AuthController.php';
        (new AuthController())->logout();
        break;

    // ==============================
    // إدارة المستخدمين (أدمن)
    // ==============================
    case 'users':
        require_once __DIR__ . '/controllers/UserController.php';
        $ctrl = new UserController();
        match ($action) {
            'create' => $ctrl->create(),
            'store' => $ctrl->store(),
            'edit' => $ctrl->edit(),
            'update' => $ctrl->update(),
            'destroy' => $ctrl->destroy(),
            default => $ctrl->index(),
        };
        break;

    // ==============================
    // حالات الوفاة
    // ==============================
    case 'deceased':
        require_once __DIR__ . '/controllers/DeceasedController.php';
        $ctrl = new DeceasedController();
        match ($action) {
            'create' => $ctrl->create(),
            'store' => $ctrl->store(),
            'edit' => $ctrl->edit(),
            'update' => $ctrl->update(),
            'destroy' => $ctrl->destroy(),
            default => $ctrl->index(),
        };
        break;

    // ==============================
    // الحجوزات
    // ==============================
    case 'bookings':
        require_once __DIR__ . '/controllers/BookingController.php';
        $ctrl = new BookingController();
        match ($action) {
            'create' => $ctrl->create(),
            'store' => $ctrl->store(),
            'pay' => $ctrl->pay(),
            'submitPayment' => $ctrl->submitPayment(),
            'updateStatus' => $ctrl->updateStatus(),
            'verifyPayment' => $ctrl->verifyPayment(),
            'rejectPayment' => $ctrl->rejectPayment(),
            'destroy' => $ctrl->destroy(),
            'cancelByUser' => $ctrl->cancelByUser(),
            'voucher' => $ctrl->voucher(),
            'print_voucher' => require_once(__DIR__ . '/views/bookings/print_voucher.php'),
            default => $ctrl->index(),
        };
        break;

    // ==============================
    // إدارة الخدمات (مقابر، مغاسل، صالات)
    // ==============================
    case 'manage-services':
        require_once __DIR__ . '/controllers/ServiceAdminController.php';
        $ctrl = new ServiceAdminController();
        match($action) {
            'create'  => $ctrl->create(),
            'store'   => $ctrl->store(),
            'edit'    => $ctrl->edit(),
            'update'    => $ctrl->update(),
            'destroy'   => $ctrl->destroy(),
            'recommend' => $ctrl->recommend(),
            default     => $ctrl->index(),
        };
        break;

    // ==============================
    // التقارير الشاملة
    // ==============================
    case 'reports':
        require_once __DIR__ . '/controllers/ReportsController.php';
        $ctrl = new ReportsController();
        $ctrl->index();
        break;

    // ==============================
    // المحفظة والتقارير المالية
    // ==============================
    case 'wallet':
        require_once __DIR__ . '/controllers/WalletController.php';
        $ctrl = new WalletController();
        match($action) {
            'update_bank' => $ctrl->updateBank(),
            'transfer'    => $ctrl->transfer(),
            'confirm'     => $ctrl->confirm(),
            'refund'      => $ctrl->refund(),
            default       => $ctrl->index(),
        };
        break;

    // ==============================
    // تحديث الموقع
    // ==============================
    case 'update_location':
        requireLogin();
        $data = json_decode(file_get_contents('php://input'), true);
        if (isset($data['latitude'], $data['longitude'])) {
            $db = getConnection();
            $stmt = $db->prepare("UPDATE users SET latitude = :lat, longitude = :lng WHERE id = :id");
            $success = $stmt->execute([
                ':lat' => (float)$data['latitude'],
                ':lng' => (float)$data['longitude'],
                ':id'  => $_SESSION['user_id']
            ]);
            echo json_encode(['status' => $success ? 'success' : 'error']);
        } else {
            echo json_encode(['status' => 'error', 'message' => 'Missing location data']);
        }
        exit;

    // ==============================
    // الصفحة الرئيسية
    // ==============================
    case 'home':
        requireLogin();
        require_once __DIR__ . '/models/Service.php';
        require_once __DIR__ . '/models/Booking.php';
        require_once __DIR__ . '/models/Deceased.php';

        $cemeteryModel = new Cemetery();
        $laundryModel = new Laundry();
        $hallModel = new Hall();
        $bookingModel = new Booking();
        $deceasedModel = new Deceased();
        $donationModel = new Donation();
        $notifModel = new Notification();

        // Fetch User's Location
        $db = getConnection();
        $userLocStmt = $db->prepare("SELECT latitude, longitude FROM users WHERE id = ?");
        $userLocStmt->execute([$_SESSION['user_id']]);
        $userLoc = $userLocStmt->fetch(PDO::FETCH_ASSOC);
        $userLat = $userLoc['latitude'] ?? null;
        $userLng = $userLoc['longitude'] ?? null;

        // Find nearest services
        $nearestServices = [];
        if ($userLat !== null && $userLng !== null) {
            $allCemeteries = $cemeteryModel->getAll();
            $allLaundries = $laundryModel->getAll();
            $allHalls = $hallModel->getAll();
            
            $findNearest = function($items) use ($userLat, $userLng) {
                $nearestItem = null;
                $minDist = INF;
                foreach($items as $i) {
                    if (isset($i['latitude'], $i['longitude']) && $i['status'] === 'active') {
                        $dist = calculateDistance($userLat, $userLng, $i['latitude'], $i['longitude']);
                        if ($dist !== null && $dist < $minDist) {
                            $minDist = $dist;
                            $nearestItem = $i;
                            $nearestItem['distance'] = round($dist, 1);
                        }
                    }
                }
                return $nearestItem;
            };

            $nearestServices['cemetery'] = $findNearest($allCemeteries);
            $nearestServices['laundry'] = $findNearest($allLaundries);
            $nearestServices['hall'] = $findNearest($allHalls);
        }

        $pageTitle = 'الرئيسية';
        ob_start();
        ?>
        <!-- Hero Section -->
        <div style="background: linear-gradient(135deg, var(--bg-mid), rgba(37,99,235,0.08)); padding: 1.8rem 1.5rem; border-radius: 18px; margin-bottom: 1.5rem; border: 1px solid rgba(37,99,235,0.15); position: relative; overflow: hidden; box-shadow: 0 6px 20px rgba(0,0,0,0.08);">
            <div style="position: absolute; top: -40px; left: -40px; width: 120px; height: 120px; background: var(--primary-color); filter: blur(70px); opacity: 0.3;"></div>
            <div style="position: absolute; bottom: -40px; right: -40px; width: 160px; height: 160px; background: var(--accent-color); filter: blur(80px); opacity: 0.15;"></div>
            
            <div style="position: relative; z-index: 2; display: flex; flex-direction: column; justify-content: space-between; align-items: center; gap: 1.2rem;">
                <div style="text-align: center;">
                    <h2 style="display:flex; align-items:center; gap:8px; font-size: clamp(1.5rem, 3.5vw, 2rem); font-weight: 800; margin-bottom: 0.3rem; text-shadow: none !important; color: var(--text-main); flex-wrap: wrap; justify-content: center;">
                        مرحباً بك، <span style="color:var(--primary-color);"><?= htmlspecialchars(currentUser()['name']) ?></span>
                        <img src="public/assets/images/logo.jpg?v=<?= time() ?>" alt="Icon" style="width:36px; height:36px; border-radius: 8px; object-fit: cover;">
                    </h2>
                    <p style="color:var(--text-muted); font-size: 0.95rem; max-width: 550px; line-height: 1.6; margin: 0 auto; text-shadow: none !important;">
                        <?php if (isProvider()): ?>
                            مرحباً بك كشريك أساسي في منصة إكرام. كيف ترى معاملة النظام معك حتى الآن؟ نحن نسعى دائماً لتوفير أفضل تجربة لك لتتمكن من أداء رسالتك الإنسانية بكل سهولة ويسر. تواصل معنا بأي اقتراحات لنجاح شراكتنا الخيّرة.
                        <?php else: ?>
                            منصة إكرام خُصصت لتوفير الكرامة للميت، والتيسير الشامل للحي. من هنا يمكنك تقديم طلبات المغاسل، حجز المقابر، واستئجار الصالات بكل يسر وسهولة.
                        <?php endif; ?>
                    </p>
                </div>
                
                <div style="background: linear-gradient(135deg, rgba(255,255,255,0.04), rgba(255,255,255,0.01)); padding: 1rem 1.5rem; border-radius: 14px; border: 1px solid rgba(212,175,55,0.25); text-align: center; backdrop-filter: blur(10px); width: 100%; max-width: 460px; box-shadow: inset 0 0 15px rgba(212,175,55,0.08), 0 6px 20px rgba(0,0,0,0.04);">
                    <div style="display: flex; justify-content: center; gap: 12px; margin-bottom: 8px;">
                        <span style="font-size: 1.3rem; background: rgba(16,185,129,0.1); padding: 8px; border-radius: 50%; color: #10b981;">🛡️</span>
                        <span style="font-size: 1.3rem; background: rgba(245,158,11,0.1); padding: 8px; border-radius: 50%; color: #f59e0b;">⏱️</span>
                        <span style="font-size: 1.3rem; background: rgba(59,130,246,0.1); padding: 8px; border-radius: 50%; color: #3b82f6;">💚</span>
                        <button onclick="updateMyLocation()" style="background: var(--primary-color); color: #fff; border: none; padding: 6px 12px; border-radius: 8px; cursor: pointer; font-size: 0.85rem; display: flex; align-items: center; gap: 5px; margin-right: auto;">
                            📍 تحديد موقعي
                        </button>
                    </div>
                    <div style="font-size: 1.05rem; font-weight: 800; color: var(--text-main); margin-bottom: 3px;">رعاية متكاملة، وبموثوقية عالية</div>
                    <div style="font-size: 0.85rem; color: var(--text-muted); line-height: 1.5;">عناية تحفظ للميت كرامته، وسرعة تخفف عنك عناء الإجراءات بوقتك الأصعب.</div>
                </div>
            </div>
        </div>

        <script>
        function updateMyLocation() {
            if (navigator.geolocation) {
                navigator.geolocation.getCurrentPosition(function(position) {
                    fetch('index.php?page=update_location', {
                        method: 'POST',
                        headers: { 'Content-Type': 'application/json' },
                        body: JSON.stringify({
                            latitude: position.coords.latitude,
                            longitude: position.coords.longitude
                        })
                    }).then(res => res.json()).then(data => {
                        if (data.status === 'success') {
                            alert('تم تحديث موقعك بنجاح. سيتم عرض الخدمات القريبة منك.');
                            location.reload();
                        } else {
                            alert('حدث خطأ أثناء تحديث الموقع.');
                        }
                    });
                }, function(error) {
                    alert('تعذر الوصول إلى موقعك. يرجى تفعيل الـ GPS والسماح بالتطبيق بالوصول للموقع.');
                });
            } else {
                alert('متصفحك لا يدعم تحديد الموقع.');
            }
        }
        </script>

        <!-- الخدمات القريبة منك -->
        <?php if ($userLat !== null && (!empty($nearestServices['cemetery']) || !empty($nearestServices['laundry']) || !empty($nearestServices['hall']))): ?>
        <div style="margin-bottom: 2rem;">
            <div style="display:flex; justify-content:space-between; align-items:center; margin-bottom: 1rem;">
                <h3 style="margin:0; font-size:1.2rem; color:var(--text-main);"><span style="color:#10b981;">📍</span> الأقرب إليك</h3>
            </div>
            <div class="graves-list">
                <?php if(!empty($nearestServices['cemetery'])): $c = $nearestServices['cemetery'];?>
                <a href="index.php?page=bookings&action=create&type=cemetery&service_id=<?= $c['id'] ?>" style="text-decoration:none; color:inherit;" class="split-card">
                    <div class="split-card-top">
                        <div class="split-card-info">
                            <h3>المقابر</h3>
                            <div class="stats">
                                <span style="direction: rtl; color:#10b981; font-weight:bold;">يبعد: <?= $c['distance'] ?> كم</span>
                                <span style="direction: rtl;">السعر: <?= number_format($c['price']) ?> ريال</span>
                            </div>
                        </div>
                        <img src="<?= !empty($c['image_url']) ? 'public/' . htmlspecialchars($c['image_url']) : 'cemetery.png' ?>" alt="مقبرة" class="split-card-img">
                    </div>
                    <div class="split-card-bottom">
                        <h3 class="split-card-title"><?= htmlspecialchars($c['name']) ?></h3>
                        <div class="split-card-desc"><?= htmlspecialchars($c['location']) ?></div>
                    </div>
                </a>
                <?php endif; ?>

                <?php if(!empty($nearestServices['laundry'])): $l = $nearestServices['laundry'];?>
                <a href="index.php?page=bookings&action=create&type=laundry&service_id=<?= $l['id'] ?>" style="text-decoration:none; color:inherit;" class="split-card">
                    <div class="split-card-top">
                        <div class="split-card-info">
                            <h3>المغاسل</h3>
                            <div class="stats">
                                <span style="direction: rtl; color:#3b82f6; font-weight:bold;">يبعد: <?= $l['distance'] ?> كم</span>
                                <span style="direction: rtl;">السعر: <?= number_format($l['price']) ?> ريال</span>
                            </div>
                        </div>
                        <img src="<?= !empty($l['image_url']) ? 'public/' . htmlspecialchars($l['image_url']) : 'washing.png' ?>" alt="مغسلة" class="split-card-img">
                    </div>
                    <div class="split-card-bottom">
                        <h3 class="split-card-title"><?= htmlspecialchars($l['name']) ?></h3>
                        <div class="split-card-desc"><?= htmlspecialchars($l['location']) ?></div>
                    </div>
                </a>
                <?php endif; ?>

                <?php if(!empty($nearestServices['hall'])): $h = $nearestServices['hall'];?>
                <a href="index.php?page=bookings&action=create&type=hall&service_id=<?= $h['id'] ?>" style="text-decoration:none; color:inherit;" class="split-card">
                    <div class="split-card-top">
                        <div class="split-card-info">
                            <h3>الصالات</h3>
                            <div class="stats">
                                <span style="direction: rtl; color:#facc15; font-weight:bold;">يبعد: <?= $h['distance'] ?> كم</span>
                                <span style="direction: rtl;">السعر: <?= number_format($h['price_per_day']) ?> ريال/يوم</span>
                            </div>
                        </div>
                        <img src="<?= !empty($h['image_url']) ? 'public/' . htmlspecialchars($h['image_url']) : 'hall.png' ?>" alt="صالة" class="split-card-img">
                    </div>
                    <div class="split-card-bottom">
                        <h3 class="split-card-title"><?= htmlspecialchars($h['name']) ?></h3>
                        <div class="split-card-desc"><?= htmlspecialchars($h['location']) ?></div>
                    </div>
                </a>
                <?php endif; ?>
            </div>
        </div>
        <?php endif; ?>

        <!-- Notifications Dashboard Block -->
        <?php 
        $unreadNotifs = array_filter($notifModel->getByUserId($_SESSION['user_id']), fn($n) => $n['is_read'] == 0);
        if (!empty($unreadNotifs)): 
        ?>
        <div style="background: rgba(239, 68, 68, 0.05); border: 1px solid rgba(239, 68, 68, 0.2); border-radius: 16px; padding: 1.5rem; margin-bottom: 2rem;">
            <div style="display:flex; justify-content:space-between; align-items:center; margin-bottom: 1rem;">
                <h3 style="margin:0; font-size: 1.2rem; display:flex; align-items:center; gap:8px; color: #ef4444;">
                    🔔 إشعارات غير مقروءة (<?= count($unreadNotifs) ?>)
                </h3>
                <a href="index.php?page=notifications" style="font-size:0.9rem; color:var(--primary-color); text-decoration:none;">عرض كل الإشعارات &larr;</a>
            </div>
            <div style="display:flex; flex-direction:column; gap:10px;">
                <?php 
                $count = 0;
                foreach($unreadNotifs as $n): 
                    if ($count >= 3) break;
                    $count++;
                    $colors = ['info'=>['#3b82f6','rgba(59,130,246,0.1)'], 'success'=>['#10b981','rgba(16,185,129,0.1)'], 'warning'=>['#f59e0b','rgba(245,158,11,0.1)'], 'error'=>['#ef4444','rgba(239,68,68,0.1)']];
                    $bg = $colors[$n['type']][1] ?? $colors['info'][1];
                    $border = $colors[$n['type']][0] ?? $colors['info'][0];
                ?>
                <div style="background:var(--card-rgba); border-right:4px solid <?= $border ?>; padding:12px 15px; border-radius:8px;">
                    <strong style="display:block; margin-bottom:5px; color:var(--text-main);"><?= htmlspecialchars($n['title']) ?></strong>
                    <p style="margin:0; font-size:0.95rem; color:var(--text-muted); line-height:1.4;"><?= nl2br(htmlspecialchars($n['message'])) ?></p>
                    <small style="display:block; margin-top:8px; color:#888; font-size:0.8rem;"><?= $n['created_at'] ?></small>
                </div>
                <?php endforeach; ?>
            </div>
        </div>
        <?php endif; ?>

        <!-- Quick Actions Grid -->
        <h3 style="margin-bottom: 0.8rem; font-size: 1.2rem; color: var(--text-main);">⚡ وصول سريع</h3>
        <div style="display: grid; grid-template-columns: repeat(auto-fit, minmax(130px, 1fr)); gap: 0.8rem; margin-bottom: 1.8rem;">
            <a href="index.php?page=graves" style="background: var(--card-rgba); border: 1px solid var(--card-border); border-radius: 16px; padding: 1.5rem 1rem; text-align: center; text-decoration: none; color: inherit; transition: all 0.3s; box-shadow: 0 4px 15px rgba(0,0,0,0.05); display: flex; flex-direction: column; align-items: center; gap: 12px;" onmouseover="this.style.transform='translateY(-5px)'; this.style.borderColor='var(--primary-color)';" onmouseout="this.style.transform='none'; this.style.borderColor='var(--card-border)';">
                <div style="width: 55px; height: 55px; border-radius: 14px; background: rgba(37,99,235,0.1); display: flex; align-items: center; justify-content: center;">
                    <img src="cemetery.png" alt="مقبرة" style="width: 30px; height: 30px; object-fit: contain;">
                </div>
                <div style="font-weight: 700; font-size: 0.95rem; color:var(--text-main);">دليل المقابر</div>
            </a>
            
            <a href="index.php?page=washers" style="background: var(--card-rgba); border: 1px solid var(--card-border); border-radius: 16px; padding: 1.5rem 1rem; text-align: center; text-decoration: none; color: inherit; transition: all 0.3s; box-shadow: 0 4px 15px rgba(0,0,0,0.05); display: flex; flex-direction: column; align-items: center; gap: 12px;" onmouseover="this.style.transform='translateY(-5px)'; this.style.borderColor='#f59e0b';" onmouseout="this.style.transform='none'; this.style.borderColor='var(--card-border)';">
                <div style="width: 55px; height: 55px; border-radius: 14px; background: rgba(245,158,11,0.1); display: flex; align-items: center; justify-content: center;">
                    <img src="washing.png" alt="مغسلة" style="width: 30px; height: 30px; object-fit: contain;">
                </div>
                <div style="font-weight: 700; font-size: 0.95rem; color:var(--text-main);">تجهيز ومغاسل</div>
            </a>

            <a href="index.php?page=halls" style="background: var(--card-rgba); border: 1px solid var(--card-border); border-radius: 16px; padding: 1.5rem 1rem; text-align: center; text-decoration: none; color: inherit; transition: all 0.3s; box-shadow: 0 4px 15px rgba(0,0,0,0.05); display: flex; flex-direction: column; align-items: center; gap: 12px;" onmouseover="this.style.transform='translateY(-5px)'; this.style.borderColor='#3b82f6';" onmouseout="this.style.transform='none'; this.style.borderColor='var(--card-border)';">
                <div style="width: 55px; height: 55px; border-radius: 14px; background: rgba(59,130,246,0.1); display: flex; align-items: center; justify-content: center;">
                    <img src="hall.png" alt="صالة" style="width: 30px; height: 30px; object-fit: contain;">
                </div>
                <div style="font-weight: 700; font-size: 0.95rem; color:var(--text-main);">الصالات</div>
            </a>

            <a href="index.php?page=donations" style="background: var(--card-rgba); border: 1px solid var(--card-border); border-radius: 16px; padding: 1.5rem 1rem; text-align: center; text-decoration: none; color: inherit; transition: all 0.3s; box-shadow: 0 4px 15px rgba(0,0,0,0.05); display: flex; flex-direction: column; align-items: center; gap: 12px;" onmouseover="this.style.transform='translateY(-5px)'; this.style.borderColor='#ef4444';" onmouseout="this.style.transform='none'; this.style.borderColor='var(--card-border)';">
                <div style="width: 55px; height: 55px; border-radius: 14px; background: rgba(239,68,68,0.1); display: flex; align-items: center; justify-content: center; font-size: 1.8rem; color:#ef4444;">💚</div>
                <div style="font-weight: 700; font-size: 0.95rem; color:var(--text-main);">منصة التبرعات</div>
            </a>
        </div>

        <!-- Featured / Ongoing Project / Offer -->
        <h3 style="margin-bottom: 1.2rem; font-size: 1.4rem; color: var(--text-main);">🌟 عن منصة إكرام</h3>
        <div style="background: linear-gradient(to right, rgba(0,0,0,0.85), rgba(0,0,0,0.6)), url('cemetery.png') no-repeat center center/cover; padding: 2.5rem; border-radius: 20px; border: 1px solid rgba(212,175,55,0.3); margin-bottom: 3rem; display: flex; flex-direction: column; align-items: flex-start; justify-content: center; min-height: 220px; position:relative; overflow:hidden;">
            <div style="position:absolute; top:20px; right:20px; background:var(--primary-color); color:#fff; font-size:0.85rem; font-weight:bold; padding:6px 16px; border-radius:20px; box-shadow: 0 4px 10px rgba(37,99,235,0.4);">رؤيتنا ورسالتنا</div>
            <h3 style="color: #fff; font-size: 1.8rem; font-weight: 900; margin-bottom: 12px; text-shadow: 0 4px 15px rgba(0,0,0,0.8);">تكريم الميت وتيسير الإجراءات لذويه</h3>
            <p style="color: rgba(255,255,255,0.9); font-size: 1.05rem; max-width: 600px; margin-bottom: 25px; line-height: 1.6; text-shadow: 0 2px 5px rgba(0,0,0,0.5);">نظام إكرام هو منصة تقنية ومجتمعية متكاملة تهدف إلى مساندة أهالي المتوفين عبر تسهيل الوصول إلى خدمات تجهيز الجنائز من حجز للمقابر والمغاسل وصالات العزاء، إضافة لفتح باب المساهمة الخيّرية والتكافل المجتمعي لنقف جنباً إلى جنب وقت الشدة.</p>
        </div>

        <?php
            // جلب بطاقة واحدة مميزة من كل خدمة أو أحدثها
            $topGrave  = $cemeteryModel->getRecommended() ?? ($cemeteryModel->getAll()[0] ?? null);
            $topWasher = $laundryModel->getRecommended() ?? ($laundryModel->getAll()[0] ?? null);
            $topHall   = $hallModel->getRecommended() ?? ($hallModel->getAll()[0] ?? null);
        ?>

        <h3 style="margin-bottom:1.5rem; color:var(--text-main); font-size: 1.4rem;">✨ خدمات موصى بها</h3>
        <div style="display: grid; grid-template-columns: repeat(auto-fit, minmax(280px, 1fr)); gap: 1.8rem; padding-bottom: 2.5rem;">
            
            <?php if ($topGrave): ?>
            <a href="index.php?page=bookings&action=create&type=cemetery&service_id=<?= $topGrave['id'] ?>" style="background:var(--card-rgba); border:1px solid var(--card-border); border-radius:24px; text-decoration:none; color:inherit; display:flex; flex-direction: column; overflow:hidden; transition:all 0.3s; box-shadow:0 8px 30px rgba(0,0,0,0.06);" onmouseover="this.style.transform='translateY(-8px)'; this.style.borderColor='var(--primary-color)';" onmouseout="this.style.transform='none'; this.style.borderColor='var(--card-border)';">
                <div style="height: 160px; position:relative;">
                    <img src="<?= !empty($topGrave['image_url']) ? 'public/' . htmlspecialchars($topGrave['image_url']) : 'cemetery.png' ?>" alt="مقبرة" style="width:100%; height:100%; object-fit:cover;">
                    <div style="position:absolute; bottom:15px; right:15px; background:rgba(0,0,0,0.75); color:#fff; box-shadow:0 4px 10px rgba(0,0,0,0.3); font-size:0.95rem; font-weight:bold; padding:8px 16px; border-radius:12px; backdrop-filter:blur(5px);">⚰️ مقبرة</div>
                </div>
                <div style="padding: 22px; display:flex; flex-direction:column; justify-content:space-between; flex-grow:1; background:var(--card-rgba); backdrop-filter: blur(10px);">
                    <div>
                        <div style="font-size: 1.3rem; font-weight:800; margin-bottom:10px; line-height:1.4; color:var(--primary-color);"><?= htmlspecialchars($topGrave['name']) ?></div>
                        <div style="font-size:1rem; color:var(--text-muted); margin:10px 0; display:flex; align-items:center; gap:8px;"><span>📍</span> <?= htmlspecialchars($topGrave['location'] ?? '-') ?></div>
                    </div>
                    <div style="display:flex; justify-content:space-between; align-items:center; margin-top:20px; border-top:1px solid rgba(255,255,255,0.1); padding-top:15px;">
                        <div style="font-weight:900; color:#10b981; font-size:1.2rem;">💰 <?= isset($topGrave['price']) && $topGrave['price']>0 ? number_format($topGrave['price']).' ريال' : 'مجاني' ?></div>
                        <span style="background:linear-gradient(135deg, #d4af37, #fde047); color:#000; font-size:1rem; padding:8px 20px; border-radius:12px; font-weight:900; box-shadow:0 4px 12px rgba(212,175,55,0.4);">اختر &larr;</span>
                    </div>
                </div>
            </a>
            <?php endif; ?>

            <?php if ($topWasher): ?>
            <a href="index.php?page=bookings&action=create&type=laundry&service_id=<?= $topWasher['id'] ?>" style="background:var(--card-rgba); border:1px solid var(--card-border); border-radius:24px; text-decoration:none; color:inherit; display:flex; flex-direction: column; overflow:hidden; transition:all 0.3s; box-shadow:0 8px 30px rgba(0,0,0,0.06);" onmouseover="this.style.transform='translateY(-8px)'; this.style.borderColor='#f59e0b';" onmouseout="this.style.transform='none'; this.style.borderColor='var(--card-border)';">
                <div style="height: 160px; position:relative;">
                    <img src="<?= !empty($topWasher['image_url']) ? 'public/' . htmlspecialchars($topWasher['image_url']) : 'washing.png' ?>" alt="مغسلة" style="width:100%; height:100%; object-fit:cover;">
                    <div style="position:absolute; bottom:15px; right:15px; background:#f59e0b; color:#fff; box-shadow:0 4px 10px rgba(0,0,0,0.3); font-size:0.95rem; font-weight:bold; padding:8px 16px; border-radius:12px;">🧼 مغسلة</div>
                </div>
                <div style="padding: 22px; display:flex; flex-direction:column; justify-content:space-between; flex-grow:1; background:var(--card-rgba); backdrop-filter: blur(10px);">
                    <div>
                        <div style="font-size: 1.3rem; font-weight:800; margin-bottom:10px; line-height:1.4; color:var(--primary-color);"><?= htmlspecialchars($topWasher['name']) ?></div>
                        <div style="font-size:1rem; color:var(--text-muted); margin:10px 0; display:flex; align-items:center; gap:8px;"><span>🧼</span> <?= !empty($topWasher['has_shroud']) ? 'يتوفر كفن' : 'لا يتوفر كفن' ?></div>
                    </div>
                    <div style="display:flex; justify-content:space-between; align-items:center; margin-top:20px; border-top:1px solid rgba(255,255,255,0.1); padding-top:15px;">
                        <div style="font-weight:900; color:#f59e0b; font-size:1.2rem;">💰 <?= isset($topWasher['price']) && $topWasher['price']>0 ? number_format($topWasher['price']).' ريال' : 'مجاني' ?></div>
                        <span style="background:linear-gradient(135deg, #d4af37, #fde047); color:#000; font-size:1rem; padding:8px 20px; border-radius:12px; font-weight:900; box-shadow:0 4px 12px rgba(212,175,55,0.4);">اختر &larr;</span>
                    </div>
                </div>
            </a>
            <?php endif; ?>

            <?php if ($topHall): ?>
            <a href="index.php?page=bookings&action=create&type=hall&service_id=<?= $topHall['id'] ?>" style="background:var(--card-rgba); border:1px solid var(--card-border); border-radius:24px; text-decoration:none; color:inherit; display:flex; flex-direction: column; overflow:hidden; transition:all 0.3s; box-shadow:0 8px 30px rgba(0,0,0,0.06);" onmouseover="this.style.transform='translateY(-8px)'; this.style.borderColor='#3b82f6';" onmouseout="this.style.transform='none'; this.style.borderColor='var(--card-border)';">
                <div style="height: 160px; position:relative;">
                    <img src="<?= !empty($topHall['image_url']) ? 'public/' . htmlspecialchars($topHall['image_url']) : 'hall.png' ?>" alt="صالة" style="width:100%; height:100%; object-fit:cover;">
                    <div style="position:absolute; bottom:15px; right:15px; background:#3b82f6; color:#fff; box-shadow:0 4px 10px rgba(0,0,0,0.3); font-size:0.95rem; font-weight:bold; padding:8px 16px; border-radius:12px;">🏢 صالة</div>
                </div>
                <div style="padding: 22px; display:flex; flex-direction:column; justify-content:space-between; flex-grow:1; background:var(--card-rgba); backdrop-filter: blur(10px);">
                    <div>
                        <div style="font-size: 1.3rem; font-weight:800; margin-bottom:10px; line-height:1.4; color:var(--primary-color);"><?= htmlspecialchars($topHall['name']) ?></div>
                        <div style="font-size:1rem; color:var(--text-muted); margin:10px 0; display:flex; align-items:center; gap:8px;"><span>👥</span> سعة <?= number_format($topHall['capacity'] ?? 0) ?> شخص</div>
                    </div>
                    <div style="display:flex; justify-content:space-between; align-items:center; margin-top:20px; border-top:1px solid rgba(255,255,255,0.1); padding-top:15px;">
                        <div style="font-weight:900; color:#3b82f6; font-size:1.2rem;">💰 <?= isset($topHall['price_per_day']) && $topHall['price_per_day']>0 ? number_format($topHall['price_per_day']).' ريال/يوم' : 'مجاني' ?></div>
                        <span style="background:linear-gradient(135deg, #d4af37, #fde047); color:#000; font-size:1rem; padding:8px 20px; border-radius:12px; font-weight:900; box-shadow:0 4px 12px rgba(212,175,55,0.4);">اختر &larr;</span>
                    </div>
                </div>
            </a>
            <?php endif; ?>

        </div>

        <?php if (isAdmin()): ?>
            <h3 style="margin-top:2rem;margin-bottom:1rem;">⚡ إجراءات سريعة</h3>
            <div style="display:flex;gap:10px;flex-wrap:wrap;">
                <a href="index.php?page=deceased&action=create" class="btn-add" style="font-size:0.9rem;">📋 تسجيل حالة وفاة</a>
                <a href="index.php?page=bookings" class="btn-add" style="font-size:0.9rem;">📅 الحجوزات
                    (<?= $bookingModel->countByStatus('pending') ?> معلق)</a>
                <a href="index.php?page=manage-services" class="btn-add" style="font-size:0.9rem;">🛠️ إدارة الخدمات</a>
                <a href="index.php?page=wallet" class="btn-add" style="font-size:0.9rem; background:#3b82f6;">💰 التقارير والعمولات</a>
                <a href="index.php?page=reports" class="btn-add" style="font-size:0.9rem; background:#8b5cf6;">📈 تقارير النشاطات</a>
                <a href="index.php?page=users" class="btn-add" style="font-size:0.9rem;">👥 إدارة المستخدمين</a>
            </div>

        <?php elseif(isProvider()): 
            $myBookings = $bookingModel->getByProviderId($_SESSION['user_id']);
            $pendingMyBookings = array_filter($myBookings, fn($b) => $b['status'] === 'pending');
            
            // جلب خدمات مقدم الخدمة الحالي
            $myCemeteries = array_filter($cemeteryModel->getAll(), fn($s) => $s['provider_id'] == $_SESSION['user_id']);
            $myLaundries  = array_filter($laundryModel->getAll(), fn($s) => $s['provider_id'] == $_SESSION['user_id']);
            $myHalls      = array_filter($hallModel->getAll(), fn($s) => $s['provider_id'] == $_SESSION['user_id']);
            $totalServices = count($myCemeteries) + count($myLaundries) + count($myHalls);
        ?>
            
            <?php if ($totalServices === 0): ?>
                <div style="background:var(--card-rgba); padding:2rem; border-radius:12px; text-align:center; margin-top:2rem; border:1px dashed var(--accent-color);">
                    <h3 style="color:var(--accent-color); margin-bottom:1rem;">👋 أهلاً بك كشريك في إكرام!</h3>
                    <p style="color:var(--text-muted); margin-bottom:2rem; font-size:1.1rem;">
                        يبدو أنك لم تقم بإضافة أي خدمة تقدمها حتى الآن.<br>أضف خدمتك ليتمكن المستخدمون من رؤيتها وطلب الحجوزات أو التبرع لها.
                    </p>
                    <div style="display:flex; gap:15px; justify-content:center; flex-wrap:wrap;">
                        <a href="index.php?page=manage-services&action=create&type=cemetery" class="btn-primary" style="background:#10b981;">➕ إضافة مقبرة</a>
                        <a href="index.php?page=manage-services&action=create&type=laundry" class="btn-primary" style="background:#3b82f6;">➕ إضافة مغسلة</a>
                        <a href="index.php?page=manage-services&action=create&type=hall" class="btn-primary" style="background:#8b5cf6;">➕ إضافة صالة</a>
                    </div>
                </div>
            <?php else: ?>
                <h3 style="margin-top:2rem;margin-bottom:1rem;">🏢 خدماتي التي أقدمها (<?= $totalServices ?>)</h3>
                <div style="display:flex;gap:10px;flex-wrap:wrap;margin-bottom:2rem;">
                    <?php if(!empty($myCemeteries)): ?>
                        <a href="index.php?page=manage-services&type=cemetery" class="btn-add" style="font-size:0.9rem;">⚰️ إدارة المقابر (<?= count($myCemeteries) ?>)</a>
                    <?php endif; ?>
                    <?php if(!empty($myLaundries)): ?>
                        <a href="index.php?page=manage-services&type=laundry" class="btn-add" style="font-size:0.9rem;">🧼 إدارة المغاسل (<?= count($myLaundries) ?>)</a>
                    <?php endif; ?>
                    <?php if(!empty($myHalls)): ?>
                        <a href="index.php?page=manage-services&type=hall" class="btn-add" style="font-size:0.9rem;">🏢 إدارة الصالات (<?= count($myHalls) ?>)</a>
                    <?php endif; ?>
                    <a href="index.php?page=manage-services" class="btn-add" style="font-size:0.9rem; background: rgba(255,255,255,0.1); border:1px dashed #fff;">➕ إضافة خدمة أخرى</a>
                </div>

                <h3 style="margin-top:2rem;margin-bottom:1rem;color:var(--accent-color);">🛎️ طلبات الحجز المباشرة لخدماتي (<?= count($pendingMyBookings) ?> قيد الانتظار)</h3>
                <?php if (empty($pendingMyBookings)): ?>
                    <p style="color:var(--text-muted); background:var(--card-rgba); padding:1rem; border-radius:12px;">لا توجد طلبات حجز جديدة قيد الانتظار في الوقت الحالي لخدماتك.</p>
                <?php else: ?>
                    <div style="overflow-x:auto;">
                        <table class="data-table">
                            <thead>
                                <tr>
                                    <th>#</th>
                                    <th>المستخدم (صاحب الطلب)</th>
                                    <th>الخدمة المطلوبة</th>
                                    <th>تاريخ ووقت الحجز</th>
                                    <th>إجراءات سريعة</th>
                                </tr>
                            </thead>
                            <tbody>
                                <?php foreach ($pendingMyBookings as $b):
                                    $typeName = match ($b['service_type']) { 'cemetery' => 'مقبرة', 'laundry' => 'مغسلة', 'hall' => 'صالة', default => ''};
                                    $details = $bookingModel->getServiceDetails($b['service_type'], $b['service_id']);
                                    $serviceName = $details['name'];
                                    ?>
                                    <tr>
                                        <td><?= $b['id'] ?></td>
                                        <td><?= htmlspecialchars($b['user_name'] ?? '-') ?></td>
                                        <td>
                                            <?= $typeName ?>: <strong><?= htmlspecialchars($serviceName) ?></strong>
                                        </td>
                                        <td>
                                            <?= htmlspecialchars($b['booking_date']) ?>
                                            <?php if (!empty($b['booking_time'])): ?>
                                                <br><small style="color:var(--text-muted);"><?= date('h:i A', strtotime($b['booking_time'])) ?></small>
                                            <?php endif; ?>
                                        </td>
                                        <td style="white-space:nowrap;">
                                            <a href="index.php?page=bookings&action=updateStatus&id=<?= $b['id'] ?>&status=accepted" class="btn-edit" style="background:rgba(16,185,129,0.2);color:#10b981;">✅ قبول</a>
                                            <a href="index.php?page=bookings&action=updateStatus&id=<?= $b['id'] ?>&status=rejected" class="btn-delete">❌ رفض</a>
                                        </td>
                                    </tr>
                                <?php endforeach; ?>
                            </tbody>
                        </table>
                    </div>
                <?php endif; ?>
                
                <div style="margin-top:1rem; display:flex; gap:10px;">
                    <a href="index.php?page=bookings" class="btn-primary" style="font-size:0.9rem;">عرض كل حجوزاتي والتفاصيل &larr;</a>
                    <a href="index.php?page=wallet" class="btn-primary" style="font-size:0.9rem; background:#3b82f6;">💳 محفظتي وحساباتي البنكية</a>
                </div>
            <?php endif; ?>

        <?php else: ?>
            <div style="margin-top: 2rem; text-align: center;">
                <a href="index.php?page=donations" class="btn-add" style="display:inline-block; font-size:1.1rem; padding: 15px 30px; background:linear-gradient(45deg, #10b981, #047857); box-shadow:0 10px 25px rgba(16,185,129,0.3);">💚 ساهم في أجر وتبرع الآن</a>
            </div>
        <?php endif; ?>
        <?php
        $content = ob_get_clean();
        require_once __DIR__ . '/views/layout.php';
        break;

    // ==============================
    // دليل المقابر (من قاعدة البيانات)
    // ==============================
    case 'graves':
        requireLogin();
        require_once __DIR__ . '/models/Service.php';
        $items = (new Cemetery())->getAll();
        require_once __DIR__ . '/views/services/graves.php';
        break;

    // ==============================
    // دليل المغاسل
    // ==============================
    case 'washers':
        requireLogin();
        require_once __DIR__ . '/models/Service.php';
        $items = (new Laundry())->getAll();
        require_once __DIR__ . '/views/services/washers.php';
        break;

    // ==============================
    // دليل الصالات
    // ==============================
    case 'halls':
        requireLogin();
        require_once __DIR__ . '/models/Service.php';
        $items = (new Hall())->getAll();
        require_once __DIR__ . '/views/services/halls.php';
        break;

    // ==============================
    // التبرعات
    // ==============================
    case 'donations':
        requireLogin();
        require_once __DIR__ . '/models/Service.php';
        $donationModel = new Donation();

        if ($action === 'store' && $_SERVER['REQUEST_METHOD'] === 'POST') {
            if (!validateCSRF($_POST['csrf_token'] ?? '')) {
                setFlash('error', 'خطأ في الحماية.');
                redirect('index.php?page=donations');
            }
            $donorName = sanitize($_POST['donor_name'] ?? '');
            $donorAmount = (float) ($_POST['amount'] ?? 0);
            $donorPurpose = sanitize($_POST['purpose'] ?? '');
            $donorReceipt = sanitize($_POST['receipt_number'] ?? '');

            $donationModel->create([
                'donor_name' => $donorName,
                'donor_phone' => sanitize($_POST['donor_phone'] ?? ''),
                'amount' => $donorAmount,
                'donation_type' => sanitize($_POST['donation_type'] ?? 'cash'),
                'purpose' => $donorPurpose,
                'user_id' => $_SESSION['user_id'],
                'receipt_number' => $donorReceipt,
                'status' => 'pending'
            ]);

            $notifDon = new Notification();
            
            // ✅ إشعار للمتبرع (تأكيد التبرع)
            $notifDon->create([
                'user_id' => $_SESSION['user_id'],
                'title'   => '💚 جزاك الله خيراً!',
                'message' => "تم تسجيل تبرعك بمبلغ " . number_format($donorAmount) . " ريال" . (!empty($donorPurpose) ? " لغرض: {$donorPurpose}" : "") . ". بانتظار تأكيد الإدارة. جعله الله في ميزان حسناتك. 🤲",
                'type'    => 'success',
            ]);

            // ✅ إشعار للمدير (تبرع جديد)
            $notifDon->notifyAdmins(
                '💚 تبرع جديد بانتظار التأكيد',
                "تبرع جديد من ({$donorName}) بمبلغ " . number_format($donorAmount) . " ريال" . (!empty($donorReceipt) ? " - سند: #{$donorReceipt}" : "") . ". يرجى التحقق من صفحة التبرعات.",
                'warning'
            );

            setFlash('success', '✅ جزاك الله خيراً، تم تسجيل التبرع بنجاح!');
            redirect('index.php?page=donations');
        }

        if (isAdmin()) {
            if ($action === 'verify') {
                $id = (int)($_GET['id'] ?? 0);
                $donationModel->updateStatus($id, 'verified');
                
                // جلب بيانات التبرع لإرسال إشعار
                $allDons = $donationModel->getAll();
                $thisDon = null;
                foreach($allDons as $d) { if($d['id'] == $id) { $thisDon = $d; break; } }
                
                if ($thisDon && !empty($thisDon['user_id'])) {
                    $notifDon = new Notification();
                    $notifDon->create([
                        'user_id' => $thisDon['user_id'],
                        'title'   => '✅ تم تأكيد تبرعك',
                        'message' => "تم التحقق من تبرعك بمبلغ " . number_format($thisDon['amount']) . " ريال واعتماده. جزاك الله خيراً وبارك لك في مالك. 🤲🕊️",
                        'type'    => 'success',
                    ]);
                }
                
                setFlash('success', '✅ تم التأكيد. سيتم احتساب المبلغ ضمن التبرعات الإجمالية.');
                redirect('index.php?page=donations');
            } elseif ($action === 'reject') {
                $id = (int)($_GET['id'] ?? 0);
                
                // جلب بيانات التبرع قبل الرفض
                $allDons = $donationModel->getAll();
                $thisDon = null;
                foreach($allDons as $d) { if($d['id'] == $id) { $thisDon = $d; break; } }
                
                $donationModel->updateStatus($id, 'rejected');
                
                if ($thisDon && !empty($thisDon['user_id'])) {
                    $notifDon = new Notification();
                    $notifDon->create([
                        'user_id' => $thisDon['user_id'],
                        'title'   => '❌ لم يتم التحقق من تبرعك',
                        'message' => "عذراً، لم نتمكن من التحقق من تبرعك بمبلغ " . number_format($thisDon['amount']) . " ريال. يرجى التأكد من صحة رقم السند وإعادة المحاولة.",
                        'type'    => 'error',
                    ]);
                }
                
                setFlash('error', '❌ تم رفض التبرع بنجاح (رقم السند غير صحيح أو لم يكتمل الدفع).');
                redirect('index.php?page=donations');
            }
        }

        $donations = isAdmin() ? $donationModel->getAll() : $donationModel->getByUserId($_SESSION['user_id']);
        $totalAmount = isAdmin() ? $donationModel->totalAmount() : $donationModel->totalAmountByUser($_SESSION['user_id']);
        require_once __DIR__ . '/views/services/donations.php';
        break;

    // ==============================
    // الإشعارات
    // ==============================
    case 'notifications':
        requireLogin();
        require_once __DIR__ . '/models/Service.php';
        $notifModel = new Notification();

        if ($action === 'markRead') {
            $notifModel->markRead((int) ($_GET['id'] ?? 0));
            redirect('index.php?page=notifications');
        } elseif ($action === 'markAllRead') {
            $notifModel->markAllRead($_SESSION['user_id']);
            setFlash('success', '✅ تم تعيين جميع الإشعارات كمقروءة.');
            redirect('index.php?page=notifications');
        }

        $notifications = $notifModel->getByUserId($_SESSION['user_id']);
        $unread = $notifModel->unreadCount($_SESSION['user_id']);
        require_once __DIR__ . '/views/services/notifications.php';
        break;

    // ==============================
    // الإعدادات
    // ==============================
    case 'settings':
        requireLogin();
        require_once __DIR__ . '/models/User.php';

        if ($action === 'update_profile' && $_SERVER['REQUEST_METHOD'] === 'POST') {
            if (!validateCSRF($_POST['csrf_token'] ?? '')) { setFlash('error', 'خطأ في الحماية.'); redirect('index.php?page=settings'); }
            $userModel = new User();
            $phone = sanitize($_POST['phone'] ?? '');
            $email = sanitize($_POST['email'] ?? '') ?: null;
            if (empty($phone)) { setFlash('error', 'رقم الهاتف مطلوب.'); redirect('index.php?page=settings'); }
            if ($userModel->phoneExists($phone, $_SESSION['user_id'])) { setFlash('error', 'رقم الهاتف مستخدم بالفعل.'); redirect('index.php?page=settings'); }
            $userModel->update($_SESSION['user_id'], ['phone' => $phone, 'email' => $email]);
            $_SESSION['user_phone'] = $phone;
            setFlash('success', '✅ تم تحديث الملف الشخصي بنجاح.');
            redirect('index.php?page=settings');
        }

        if ($action === 'update_password' && $_SERVER['REQUEST_METHOD'] === 'POST') {
            if (!validateCSRF($_POST['csrf_token'] ?? '')) { setFlash('error', 'خطأ في الحماية.'); redirect('index.php?page=settings'); }
            $password = $_POST['password'] ?? '';
            $confirm = $_POST['confirm_password'] ?? '';
            if (strlen($password) < 6) { setFlash('error', 'كلمة المرور يجب أن تكون 6 أحرف على الأقل.'); redirect('index.php?page=settings'); }
            if ($password !== $confirm) { setFlash('error', 'كلمات المرور غير متطابقة.'); redirect('index.php?page=settings'); }
            $userModel = new User();
            $userModel->update($_SESSION['user_id'], ['password' => $password]);
            setFlash('success', '🔒 تم تحديث كلمة المرور بنجاح.');
            redirect('index.php?page=settings');
        }

        if ($action === 'update_bank' && $_SERVER['REQUEST_METHOD'] === 'POST') {
            if (!validateCSRF($_POST['csrf_token'] ?? '')) { setFlash('error', 'خطأ في الحماية.'); redirect('index.php?page=settings'); }
            $userModel = new User();
            $bankName = sanitize($_POST['bank_name'] ?? '');
            $bankAccount = sanitize($_POST['bank_account'] ?? '');
            if ($bankName && $bankAccount) {
                $userModel->updateBankDetails($_SESSION['user_id'], $bankName, $bankAccount);
                setFlash('success', '🏦 تم تحديث بيانات الحساب البنكي.');
            } else {
                setFlash('error', 'يرجى تعبئة جميع الحقول.');
            }
            redirect('index.php?page=settings');
        }

        require_once __DIR__ . '/views/settings.php';
        break;

    // ==============================
    // حسابي
    // ==============================
    case 'account':
        requireLogin();
        require_once __DIR__ . '/models/Booking.php';
        require_once __DIR__ . '/models/Deceased.php';
        $bookingModel = new Booking();
        $deceasedModel = new Deceased();

        if ($action === 'update_bank' && $_SERVER['REQUEST_METHOD'] === 'POST') {
            if (!validateCSRF($_POST['csrf_token'] ?? '')) {
                setFlash('error', 'خطأ في الحماية.');
                redirect('index.php?page=account');
            }
            require_once __DIR__ . '/models/User.php';
            $userModel = new User();
            $bankName = sanitize($_POST['bank_name'] ?? '');
            $bankAccount = sanitize($_POST['bank_account'] ?? '');
            if ($bankName && $bankAccount) {
                $userModel->updateBankDetails($_SESSION['user_id'], $bankName, $bankAccount);
                setFlash('success', '💳 تم تحديث بيانات حسابك البنكي بنجاح.');
            } else {
                setFlash('error', 'يرجى تعبئة جميع الحقول.');
            }
            redirect('index.php?page=account');
        }

        if ($action === 'update_profile' && $_SERVER['REQUEST_METHOD'] === 'POST') {
            if (!validateCSRF($_POST['csrf_token'] ?? '')) {
                setFlash('error', 'خطأ في الحماية.');
                redirect('index.php?page=account');
            }
            require_once __DIR__ . '/models/User.php';
            $userModel = new User();
            
            $phone = sanitize($_POST['phone'] ?? '');
            $email = sanitize($_POST['email'] ?? '') ?: null;
            $password = $_POST['password'] ?? '';
            
            if (empty($phone)) {
                setFlash('error', 'رقم الهاتف مطلوب.');
                redirect('index.php?page=account');
            }
            if ($userModel->phoneExists($phone, $_SESSION['user_id'])) {
                setFlash('error', 'رقم الهاتف هذا مستخدم بالفعل لحساب آخر.');
                redirect('index.php?page=account');
            }
            
            $updateData = ['phone' => $phone, 'email' => $email];
            if (!empty($password)) {
                if (strlen($password) < 6) {
                    setFlash('error', 'كلمة المرور يجب أن تكون 6 أحرف على الأقل.');
                    redirect('index.php?page=account');
                }
                $updateData['password'] = $password; // Password gets hashed inside the model
            }
            
            if ($userModel->update($_SESSION['user_id'], $updateData)) {
                $_SESSION['user_phone'] = $phone; // Update session if phone changes
                setFlash('success', '✅ تم تحديث بيانات الحساب الشخصي بنجاح.');
            } else {
                setFlash('error', 'لم يتم إجراء أي تغيير.');
            }
            redirect('index.php?page=account');
        }

        if ($action === 'upload_grave_image' && $_SERVER['REQUEST_METHOD'] === 'POST') {
            if (!validateCSRF($_POST['csrf_token'] ?? '')) {
                setFlash('error', 'خطأ في الحماية.');
                redirect('index.php?page=account');
            }
            $deceasedId = (int)($_POST['deceased_id'] ?? 0);
            $userId = $_SESSION['user_id'];
            
            $dec = $deceasedModel->getById($deceasedId);
            if ($dec && $dec['registered_by'] == $userId) {
                if (isset($_FILES['grave_image']) && $_FILES['grave_image']['error'] === UPLOAD_ERR_OK) {
                    $uploadDir = __DIR__ . '/uploads/graves/';
                    if (!is_dir($uploadDir)) mkdir($uploadDir, 0777, true);
                    
                    $fileName = 'grave_' . $deceasedId . '_' . time() . '.jpg';
                    $targetPath = $uploadDir . $fileName;
                    
                    if (move_uploaded_file($_FILES['grave_image']['tmp_name'], $targetPath)) {
                        $deceasedModel->update($deceasedId, [
                            'full_name' => $dec['full_name'],
                            'death_date' => $dec['death_date'],
                            'burial_date' => $dec['burial_date'],
                            'age' => $dec['age'],
                            'gender' => $dec['gender'],
                            'cause_of_death' => $dec['cause_of_death'],
                            'grave_image' => 'uploads/graves/' . $fileName
                        ]);
                        setFlash('success', '✅ تم رفع صورة الدفن بنجاح!');
                    } else {
                        setFlash('error', '❌ حدث خطأ أثناء رفع الصورة.');
                    }
                }
            }
            redirect('index.php?page=account');
        }

        $myBookings = $bookingModel->getByUserId($_SESSION['user_id']);
        foreach ($myBookings as &$b) {
            $b['service_name'] = $bookingModel->getServiceDetails($b['service_type'], $b['service_id'])['name'];
        }
        $myDeceased = $deceasedModel->getByUserId($_SESSION['user_id']);
        require_once __DIR__ . '/views/services/account.php';
        break;

    // ==============================
    // 404
    // ==============================
    default:
        http_response_code(404);
        echo '<div style="text-align:center;margin-top:20vh;font-family:Tajawal;color:#ef4444;">
              <h1>404</h1><p>الصفحة غير موجودة</p>
              <a href="index.php?page=home" style="color:#10b981;">العودة للرئيسية</a></div>';
        break;
}
