import { Strategy as LocalStrategy } from 'passport-local';
import userService from '../../services/userService.js';

const localStrategy = new LocalStrategy(
    {
        usernameField: 'email',
    },
    async (email, password, done) => {
        try{
            const user = await userService.getUser(email, password);
            if (!user) {
                return done(null, false); // 유저가 없거나 유저가 있으나 비밀번호를 틀린  경우
            }
            return done(null, user); // 유저도 있으며 비밀번호도 맞는 경우
        } catch (error) {
            return done(error); // 유저를 찾아오는데, 만약 에러가 발생할 경우
        }
    }
);

export default localStrategy;