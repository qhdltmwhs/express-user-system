import bcrypt from 'bcrypt';
import jwt from 'jsonwebtoken';
import userRepository from '../repositories/userRepository.js';

async function hashingPassword(password) {
    return bcrypt.hash(password, 10);  
}

async function createUser(user) {
    const existedUser = await userRepository.findByEmail(user.email);

    if (existedUser) {
        const error = new Error('User already exists');
        error.code = 422;
        error.data = { email: user.email };
        throw error;
    }

    const hashedPassword = await hashingPassword(user.password);
    
    // 👉 한 줄 요약 { ...user, password: hashedPassword } = user 
    // 객체의 모든 속성을 복사한 뒤, password 값만 hashedPassword로 교체한 새로운 객체 생성
    const createdUser = await userRepository.save({ ...user, password: hashedPassword });

    return filterSensitiveUserData(createdUser);
}

async function getUser(email, password) {
    const user = await userRepository.findByEmail(email);

    if (!user) {
        const error = new Error('Unauthorized');
        error.code = 401;
        throw error;
    }

    verifyPassword(password, user.password);
    return filterSensitiveUserData(user);
}

async function getUserById(id) {
  const user = await userRepository.findById(id);

  if (!user) {
    const error = new Error('Not Found');
    error.code = 404;
    throw error;
  }

  return filterSensitiveUserData(user);
}

async function updateUser(id, data) {
  return await userRepository.update(id, data);
}

async function oauthCreateOrUpdate(provider, providerId, email, name) {
  const user = await userRepository.createOrUpdate(provider, providerId, email, name);
  return filterSensitiveUserData(user);
}


async function verifyPassword(inputPassword, savedPassword) {
    const isValid = await bcrypt.compare(inputPassword, savedPassword);

    if (!isValid) {
        const error = new Error('Unauthorized');
        error.code = 401;
        throw error;
    }
}

async function refreshToken(userId, refreshToken) {
    const user = await userRepository.findById(userId);
    if (!user || user.refreshToken !== refreshToken) {
        const error = new Error('Unauthorized');
        error.code = 401;
        throw error;
    }
    const accessToken = createToken(user);
    const newRefreshToken = createToken(user, 'refresh');

    return { accessToken, newRefreshToken };
}

function createToken(user, type) {
    // 실무에서의 토큰 생성 함수
    // 실무에서는 토큰 생성 함수를 동기로 만드는 경우가 대부분입니다.
    // jwt.sign()과 같은 토큰 생성 라이브러리 함수는 대부분 CPU-intensive(계산 집약적)한 작업이지만, 
    // 그 시간이 매우 짧기 때문에 굳이 비동기로 처리할 필요가 없습니다

    // 발급할 때 expiresIn 옵션으로 유효기간을 설정해 줄 수 있습니다. 
    // 유효기간 뿐만 아니라 algorithm, subject, issuer 등 
    // 여러 옵션들을 지원해주고 있으며 필요에 따라서 추가적으로 설정해서 사용하면 됩니다.
    const payload = { userId: user.id };
    const options = { expiresIn: type === 'refresh' ? '2w' : '1h' };

    // jwt.sign(payload, secretOrPrivateKey, [options])
    // node-jsonwebtoken 라이브러리에서 jwt.sign 함수를 사용할 때, 
    // options 객체에 algorithm을 명시하지 않으면 기본적으로 HS256 (HMAC SHA256) 알고리즘을 사용합니다.
    return jwt.sign(payload, process.env.JWT_SECRET, options);
}

function filterSensitiveUserData(user) {
    // password 와 refreshToken은 민감한 정보이니 filterSensitiveUserData에서 해당 필드가 보이지 않도록 해줍시다.
    const { password, refreshToken, ...rest } = user;
    return rest;
}

export default { 
    createUser,
    getUser,
    createToken,
    refreshToken,
    updateUser,
    getUserById,
    oauthCreateOrUpdate,
};
