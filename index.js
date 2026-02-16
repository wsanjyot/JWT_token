const express = require('express');
const app = express();
app.use(express.json());
const jwt = require('jsonwebtoken');

const users = [
{
    id : "1",
    name : "John",
    password : "john123",
    isAdmin : true,
},

{
    id : "2",
    name : "Jane",
    password : "jane123",
    isAdmin : false,
}
]   

let refreshTokens = [];

app.post('/api/refresh' , (req, res) => {
    const refreshtoken = req.body.token;
    if(!refreshtoken) return res.status(401).json({message: "You are not authenticated"});

    if(!refreshTokens.includes(refreshtoken)) {
        return res.status(403).json({message: "Refresh token is not valid"});
    }

    jwt.verify(refreshtoken, "jwtRefreshSecret", (err, user) => {
        err && console.log(err);

        refreshTokens = refreshTokens.filter((token) => token !== refreshtoken);

        const newaccesstoken = generateAccessToken(user);
        const newrefreshtoken = generateRefreshToken(user);

        refreshTokens.push(newrefreshtoken);

        res.status(200).json({
            accessToken: newaccesstoken,
            refreshToken: newrefreshtoken,
        })
    })

})

const generateAccessToken = (user) => {
  return jwt.sign({id: user.id , isAdmin: user.isAdmin}, "jwtSecret", {expiresIn: "30m"});
       
}

const generateRefreshToken = (user) => {
return jwt.sign({id: user.id , isAdmin: user.isAdmin}, "jwtRefreshSecret")
}

app.post('/api/login', (req, res) => {
    const { username, password } = req.body;
     const user = users.find( u => {
        return u.name === username && u.password === password;
    });
    if(user) {
        // generate an acesss token 
       const accessToken = generateAccessToken(user);
        const refreshToken = generateRefreshToken(user);

        refreshTokens.push(refreshToken);

         res.json({
            username: user.username,
            isAdmin: user.isAdmin,
            accessToken,
            refreshToken,
        })
        
    } else {
        res.status(401).json({message: "Invalid credentials"});
    }
})


const verify = (req, res, next) =>{
    const authHeader = req.headers.authorization;
    if(authHeader) {
        const token = authHeader.split(" ")[1];
        
        jwt.verify(token, "jwtSecret" , (err, user) => {
            if(err) {
                res.status(403).json({message: "Token is not valid"});
            }
            req.user = user;
            next();
            
        })
    }else{
        res.status(401).json({message: "You are not authenticated"});
    }
}

app.delete('/api/users/:userId', verify, (req, res) => {
    if(req.user.id === req.params.userId || req.user.isAdmin) {
        res.status(200).json({message: "User has been deleted"});
    }else{
        res.status(403).json({message: "You are not allowed to delete this user"});
    }
})

app.post('/api/logout',verify, (req, res) => {
    const refreshToken = req.body.token;
    refreshTokens = refreshTokens.filter(token => token !== refreshToken);
    res.status(200).json({ message: "Logged out successfully"});
})

app.listen(5000, () => {
    console.log('API is running on port 5000');
})