import express from 'express';

import userService from '../services/userService.js';
import auth from '../middlewares/auth.js';
import passport from '../config/passport.js';

const userController = express.Router();

userController.post('/users', async (req, res, next) => {
    try {
        const user = await userService.createUser(req.body);
        return res.status(201).json(user);
    } catch (error) {
        next(error);
    }
});

userController.post('/login', async (req, res, next) => {
    const { email, password } = req.body;
    try {
        const user = await userService.getUser(email, password);

        // return jwt.sign(payload, process.env.JWT_SECRET, options);가 반환하는 결과는 **JWT 문자열(string)**입니다. 
        // 이 문자열이 바로 우리가 '토큰'이라고 부르는 것입니다. 
        // 이 토큰은 세 부분(헤더, 페이로드, 시그니처)으로 나뉘며, 각 부분은 Base64URL로 인코딩된 문자열입니다. 
        // 이 전체 문자열이 클라이언트에게 전송되어 인증에 사용됩니다.
        const accessToken = userService.createToken(user);
        const refreshToken = userService.createToken(user, 'refresh');

        await userService.updateUser(user.id, { refreshToken });
        res.cookie('refreshToken', refreshToken, {
            httpOnly: true, // 이 쿠키는 JavaScript로 접근할 수 없습니다. XSS 공격을 막는 데 필수적입니다.
            sameSite: 'none', // 모든 도메인(cross-site)에서 쿠키를 보낼 수 있습니다.
            secure: true // HTTPS 프로토콜에서만 쿠키를 전송합니다.
        });

        // {
        //     "accessToken": "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJ1c2VySWQiOjIsImlhdCI6MTcyMTg0MjY0NywiZXhwIjoxNzIxODQ2MjQ3fQ.hfTze5kBB0_aSFyeQRIv1ddfLIiyde2vRZAZhZ4uD8g"
        // }
        // 문자열 accessToken 을 { accessToken : accessToken 문자열 } 형태로 내보내기
        return res.status(200).json({ accessToken });

    } catch (error) {
        next(error);
    }
});

userController.post('token/refresh', auth.verifyRefreshToken, async (req, res, next) => {
    try {
        const { refreshToken } = req.cookies;
        const { userId } = req.auth;
        const { accessToken, newRefreshToken } = await userService.refreshToken(userId, refreshToken);
        await userService.updateUser(userId, { refreshToken: newRefreshToken });

        res.cookie('refreshToken', newRefreshToken, {
            path: '/token/refresh',
            httpOnly: true,
            sameSite: 'none',
            secure: true,
        });

        return res.json({ accessToken });
    } catch (error) {
        next(error);
    }
});

userController.post('/session-login', passport.authenticate('local'), async (req, res, next) => {
    const { email, password } = req.body;

    try {
        const user = await userService.getUser(email, password);
        req.session.userId = user.id;

        //상태 코드 명시 하지 않으면 defalut value 200 적용
        return res.json(user);
    } catch (error) {
        next(error);
    }
});

// google 로그인 화면을 보여줄 라우트를 하나 정의
userController.get('/auth/google', passport.authenticate('google', { scope: ['profile', 'email'] }));

// google 로그인 이후 토큰 발행 방식으로 정함 (async를 추가 (데이터베이스에 refreshToken 저장)
userController.get('/auth/google/callback', passport.authenticate('google'), async (req, res, next) => {
    const { id } = req.user;
    const accessToken = userService.createToken(id);
    const refreshToken = userService.createToken(id, 'refresh');

    // 데이터베이스에 refreshToken 저장 (별도 추가한 코드)
    await userService.updateUser(id, { refreshToken });

    res.cookie('refreshToken', refreshToken, {
        httpOnly: true,
        sameSite: 'none',
        secure: true,
    });

    return res.json({ accessToken });
});

export default userController;
