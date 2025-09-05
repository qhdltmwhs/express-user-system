import { expressjwt } from 'express-jwt';
import userRepository from '../repositories/userRepository.js';
import reviewRepository from '../repositories/reviewRepository.js';

function throwUnauthorizedError() {
    // 인증되지 않은 경우 401 에러를 발생시키는 함수
    const error = new Error('Unauthorized');
    error.code = 401;
    throw error;
}

async function verifySessionLogin(req, res, next) {
    // 세션에서 사용자 정보를 읽어옴
    try {
        const { userId } = req.session;

        // 로그인되어있지 않으면 인증 실패
        if (!userId) {
            throwUnauthorizedError();
        }

        const user = await userRepository.findById(req.session.userId);

        if (!user) {
            throwUnauthorizedError();
        }

        // 이후 편리성을 위한 유저 정보 전달
        req.user = {
            id: req.session.userId,
            email: user.email,
            name: user.name,
            provider: user.provider,
            providerId: user.providerId,
        };

        // 사용자가 로그인되어 있다면 다음 미들웨어 처리
        next();
    } catch (error) {
        next(error);
    }
}

async function verifyReviewAuth(req, res, next) {
    const { id: reviewId } = req.params;
    try {
        const review = await reviewRepository.getById(reviewId);

        if (!review) {
            const error = new Error('Review not found');
            error.code = 404;
            throw error;
        }

        // Custom JWT 미들웨어를 사용할 때 (`express-jwt` 등)
        // 토큰의 payload를 req.user에 직접 주입했을 경우 사용
        // if (review.authorId !== req.user.userId) {
        //     const error = new Error('Forbidden');
        //     error.code = 403;
        //     throw error;
        // }

        // Passport.js JWT 전략을 사용할 때
        // Passport는 DB에서 조회한 user 객체 전체를 req.user에 주입합니다.
        if (review.authorId !== req.user.id) {
            const error = new Error('Forbidden');
            error.code = 403;
            throw error;
        }

        return next();
    } catch (error) {
        next(error);
    }
}

/**
 * express-jwt 라이브러리는 JWT의 payload를 객체로 만들어 requestProperty 옵션에서 지정한 이름으로 리퀘스트 객체에 지정하게 되는데요.
 * 해당 옵션의 기본 값은 auth이며, 원하는 값으로 변경하여 사용이 가능합니다.
 * 이번 레슨에서는 user로 지정해서 사용해보도록 할게요. << requestProperty: 'user', >>
 */
const verifyAccessToken = expressjwt({
    secret: process.env.JWT_SECRET,
    algorithms: ['HS256'],
    requestProperty: 'user',
});

const verifyRefreshToken = expressjwt({
    secret: process.env.JWT_SECRET,
    algorithms: ['HS256'],
    getToken: (req) => req.cookies.refreshToken,
});

function passportAuthenticateSession(req, res, next) {
    if (!req.isAuthenticated()) {
        return res.status(401).json({ message: 'Unauthorized' });
    }
    return next();
}

export default {
    verifySessionLogin,
    verifyReviewAuth,
    verifyAccessToken,
    verifyRefreshToken,
    passportAuthenticateSession,
};
