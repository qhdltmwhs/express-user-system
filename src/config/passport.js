import passport from 'passport';
import userRepository from '../repositories/userRepository.js';
import localStrategy from '../middlewares/passport/localStrategy.js';
import jwtStrategy from '../middlewares/passport/jwtStrategy.js';
import googleStrategy from '../middlewares/passport/googleStrategy.js';

passport.use('local', localStrategy);
passport.use('access-token', jwtStrategy.accessTokenStrategy);
passport.use('refresh-token', jwtStrategy.refreshTokenStrategy);
passport.use('google', googleStrategy);

// Passport로 localStrategy를 사용하려면 한가지 더 구현해야 하는 부분이 있습니다. 바로 serializeUser와 deserializeUser가 입니다.
// serializeUser는 세션에 어떤 데이터를 저장할지를 정의합니다. 여기서는 로그인 성공 시 세션에 저장할 데이터, 유저의 id를 넘겨줍니다.
// deserializeUser는 세션에 저장된 데이터를 가지고 데이터베이스에서 실제 데이터를 어떻게 가져올지를 정의합니다.
passport.serializeUser((user, done) => {
    done(null, user.id);
});

passport.deserializeUser(async (id, done) => {
    try{
        const user = userRepository.findById(id);
        done(null, user);
    } catch(error) {
        done(error);
    }
});

export default passport;
