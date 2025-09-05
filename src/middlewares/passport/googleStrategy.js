import GoogleStrategy from 'passport-google-oauth20';
import userService from '../../services/userService.js';

const googleStrategyOptions = {
    clientID: process.env.GOOGLE_CLIENT_ID,
    clientSecret: process.env.GOOGLE_CLIENT_SECRET,
    callbackURL: '/auth/google/callback'
};

async function verify(accessToken, refreshToken, profile, done) {
    const user = await userService.oauthCreateOrUpdate(
        profile.provider, // 인증 제공자(google 등)를 나타냅니다.
        profile.id, // 해당 제공자 내에서 사용자의 고유 ID입니다.
        profile.emails[0].value, // 사용자의 이메일 주소입니다.
        profile.displayName // 사용자의 이름입니다.
    );
    done(null, user); //  Passport.js에 인증이 성공했음을 알리고, 데이터베이스에서 가져온 user 객체를 전달합니다
}

// 결론적으로, 이 파일은 소셜 로그인의 핵심인 '인증 후 사용자 정보 처리' 로직을 담당하며, 
// verify 함수 내에서 profile 객체의 데이터를 데이터베이스에 연동하는 과정을 보여줍니다.
const googleStrategy = new GoogleStrategy(googleStrategyOptions, verify);

export default googleStrategy;