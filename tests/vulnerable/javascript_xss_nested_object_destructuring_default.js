const user = {
    profile: {
        name: window.location.search
    }
};

const {
    profile: { name = "Guest" }
} = user;

element.innerHTML = name;
