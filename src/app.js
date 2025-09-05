import 'dotenv/config';
import express from 'express';
import cookieParser from 'cookie-parser';
import session from 'express-session';

import passport from './config/passport.js';
import userController from './controllers/userController.js';
import productController from './controllers/productController.js';
import reviewController from './controllers/reviewController.js';
import errorHandler from './middlewares/errorHandler.js';

const app = express();
const port = process.env.PORT || 3000;

app.use(express.json());
app.use(cookieParser());

// ✅ 세션은 여기에 두는 게 적
app.use(
    session({
        secret: process.env.SESSION_SECRET,
        resave: false,
        saveUninitialized: true,
    }),
);

// Passport 초기화 미들웨어 추가
app.use(passport.initialize());
app.use(passport.session());

app.use('', userController);
app.use('/products', productController);
app.use('/reviews', reviewController);

app.use(errorHandler);

app.listen(port, () => {
    console.log(`Server is running on port ${port}`);
});
