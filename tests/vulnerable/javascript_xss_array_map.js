const input = window.location.search;
const values = [input];

const renderedValues = values.map(value => value);
document.getElementById("output").innerHTML = renderedValues[0];
